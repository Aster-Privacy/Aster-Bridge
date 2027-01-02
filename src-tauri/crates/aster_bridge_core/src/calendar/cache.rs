//
// Aster Communications Inc.
//
// Copyright (c) 2026 Aster Communications Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later
//
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::sync::Arc;
use std::time::{Duration, Instant};

use rand_core::{OsRng, RngCore};
use sha2::{Digest, Sha256};
use uuid::Uuid;
use zeroize::Zeroizing;

use super::api::{CalendarApiError, CalendarRow, EventRow, SyncCursor};
use super::codec::{
    blob_revision, decode_calendar_payload, decode_event_payload, now_ms, BlobMap, CalendarCodec, IndexEntry,
    RowStamps, SecretBlob,
};
use super::crypto::{blob_format, decrypt_blob, Binding, CalendarCryptoError, FORMAT_V3};
use super::keys::CalendarKeyring;
use crate::api_client::ApiClient;

pub const RENDER_LRU_ENTRIES: usize = 512;
pub const RENDER_LRU_BYTES: usize = 32 * 1024 * 1024;
pub const SYNC_LOG_ENTRIES: usize = 10_000;
pub const SYNC_LOG_MAX_AGE_MS: i64 = 30 * 24 * 60 * 60 * 1000;
pub const DECRYPT_CHUNK_ROWS: usize = 256;
pub const CURSOR_MAX_AGE_MS: i64 = 20 * 24 * 60 * 60 * 1000;
pub const FRESH_MAX_AGE: Duration = Duration::from_secs(5);
pub const SYNC_TOKEN_PREFIX: &str = "https://aster.invalid/ns/sync/";
const MAX_DELTA_PAGES: usize = 200;
const BACKOFF_FIRST: Duration = Duration::from_secs(5);
const BACKOFF_MAX: Duration = Duration::from_secs(600);
const BACKOFF_REVOKED: Duration = Duration::from_secs(300);
const RETRY_AFTER_MAX_SECS: u64 = 3600;
const MAX_FULL_PAGES: usize = 400;
const MAX_UID_NAME_LEN: usize = 200;
const MAX_OBJECT_STEM_LEN: usize = 255;
const MAX_OBJECT_NAME_LEN: usize = 260;
const MAX_FLOORS: usize = 262_144;
const ETAG_DOMAIN: &[u8] = b"aster-caldav-etag-v1\0";
const CTAG_DOMAIN: &[u8] = b"aster-caldav-ctag-v1\0";

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{:02x}", b)).collect()
}

fn name_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'@' | b'+' | b'~' | b'-')
}

pub fn valid_object_name(name: &str) -> bool {
    if name.len() > MAX_OBJECT_NAME_LEN || name.starts_with('.') {
        return false;
    }
    let Some(stem) = name.strip_suffix(".ics") else {
        return false;
    };
    !stem.is_empty() && stem.len() <= MAX_OBJECT_STEM_LEN && stem.bytes().all(name_char)
}

fn uid_is_name(uid: &str) -> bool {
    !uid.is_empty() && uid.len() <= MAX_UID_NAME_LEN && !uid.starts_with('.') && uid.bytes().all(name_char)
}

fn hashed_name(value: &str) -> String {
    let digest = Sha256::digest(value.as_bytes());
    format!("h-{}.ics", hex(&digest[..16]))
}

pub fn derived_name(uid: &str) -> String {
    if uid_is_name(uid) {
        format!("{}.ics", uid)
    } else {
        hashed_name(uid)
    }
}

pub fn etag_for(ics: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(ETAG_DOMAIN);
    hasher.update(ics.as_bytes());
    format!("\"{}\"", hex(&hasher.finalize()[..16]))
}

pub fn ctag_for<'a>(members: impl IntoIterator<Item = (&'a str, &'a str)>) -> String {
    let mut sorted: Vec<(&str, &str)> = members.into_iter().collect();
    sorted.sort();
    let mut hasher = Sha256::new();
    hasher.update(CTAG_DOMAIN);
    for (href, etag) in sorted {
        hasher.update(href.as_bytes());
        hasher.update([0u8]);
        hasher.update(etag.as_bytes());
        hasher.update([0u8]);
    }
    format!("\"{}\"", hex(&hasher.finalize()[..16]))
}

fn parse_ms(value: Option<&str>) -> Option<i64> {
    chrono::DateTime::parse_from_rfc3339(value?)
        .ok()
        .map(|at| at.timestamp_millis())
}

fn new_epoch() -> String {
    let mut bytes = [0u8; 16];
    OsRng.fill_bytes(&mut bytes);
    hex(&bytes)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RowDecode {
    Pending,
    Indexed { entry: IndexEntry, revision: i64 },
    Unsupported,
    Undecryptable,
}

#[derive(Clone)]
pub struct CachedRow {
    pub id: Uuid,
    pub calendar_id: Uuid,
    pub version: i64,
    pub updated_at: String,
    pub created_at: Option<String>,
    pub encrypted_blob: String,
    pub blob_nonce: String,
    pub decode: RowDecode,
}

impl CachedRow {
    pub fn from_event(row: EventRow) -> Option<Self> {
        if row.deleted {
            return None;
        }
        Some(Self {
            id: row.id,
            calendar_id: row.calendar_id,
            version: row.version,
            updated_at: row.updated_at,
            created_at: row.created_at,
            encrypted_blob: row.encrypted_blob?,
            blob_nonce: row.blob_nonce?,
            decode: RowDecode::Pending,
        })
    }

    pub fn binding(&self) -> Binding {
        Binding::event(self.calendar_id, self.id)
    }

    pub fn stamps(&self) -> RowStamps {
        let updated_ms = parse_ms(Some(&self.updated_at)).unwrap_or(0);
        RowStamps {
            created_ms: parse_ms(self.created_at.as_deref()).unwrap_or(updated_ms),
            updated_ms,
        }
    }

    pub fn entry(&self) -> Option<&IndexEntry> {
        match &self.decode {
            RowDecode::Indexed { entry, .. } => Some(entry),
            _ => None,
        }
    }

    pub fn open(&self, ring: &CalendarKeyring) -> Result<SecretBlob, CalendarCryptoError> {
        let opened = decrypt_blob(ring, &self.encrypted_blob, &self.blob_nonce, &self.binding())?;
        decode_event_payload(&opened.plaintext).map_err(|_| CalendarCryptoError::Malformed)
    }
}

pub fn decode_event_row(ring: &CalendarKeyring, codec: &dyn CalendarCodec, row: &mut CachedRow) {
    let opened = match decrypt_blob(ring, &row.encrypted_blob, &row.blob_nonce, &row.binding()) {
        Ok(opened) => opened,
        Err(_) => {
            row.decode = RowDecode::Undecryptable;
            return;
        }
    };
    row.decode = match decode_event_payload(&opened.plaintext) {
        Err(_) => RowDecode::Unsupported,
        Ok(blob) => match codec.index(&blob) {
            Ok(entry) => RowDecode::Indexed {
                revision: blob_revision(&blob),
                entry,
            },
            Err(_) => RowDecode::Unsupported,
        },
    };
}

pub fn decode_event_rows(ring: &CalendarKeyring, codec: &dyn CalendarCodec, rows: &mut [CachedRow]) {
    for row in rows.iter_mut() {
        decode_event_row(ring, codec, row);
    }
}

pub struct CachedCalendar {
    pub id: Uuid,
    pub version: i64,
    pub updated_at: String,
    pub is_visible: bool,
    pub is_default: bool,
    pub encrypted_blob: String,
    pub blob_nonce: String,
    pub name: Option<Zeroizing<String>>,
    pub color: Option<String>,
    pub readable: bool,
    pub format: Option<u8>,
    pub revision: i64,
}

impl CachedCalendar {
    pub fn from_row(ring: &CalendarKeyring, row: CalendarRow) -> Option<Self> {
        if row.deleted {
            return None;
        }
        let encrypted_blob = row.encrypted_blob?;
        let blob_nonce = row.blob_nonce?;
        let opened = decrypt_blob(ring, &encrypted_blob, &blob_nonce, &Binding::calendar(row.id))
            .ok()
            .and_then(|opened| Some((opened.format, decode_calendar_payload(&opened.plaintext).ok()?)));
        let (name, color, readable, format, revision) = match &opened {
            Some((format, blob)) => (
                blob.get("name")
                    .and_then(|v| v.as_str())
                    .map(|v| Zeroizing::new(v.to_string())),
                blob.get("color").and_then(|v| v.as_str()).map(str::to_string),
                true,
                Some(*format),
                blob_revision(blob),
            ),
            None => (None, None, false, None, 0),
        };
        Some(Self {
            id: row.id,
            version: row.version,
            updated_at: row.updated_at,
            is_visible: row.is_visible.unwrap_or(true),
            is_default: row.is_default.unwrap_or(false),
            encrypted_blob,
            blob_nonce,
            name,
            color,
            readable,
            format,
            revision,
        })
    }

    pub fn open(&self, ring: &CalendarKeyring) -> Result<SecretBlob, CalendarCryptoError> {
        let opened = decrypt_blob(ring, &self.encrypted_blob, &self.blob_nonce, &Binding::calendar(self.id))?;
        decode_calendar_payload(&opened.plaintext).map_err(|_| CalendarCryptoError::Malformed)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupEntry {
    pub href: String,
    pub uid: String,
    pub uid_override: Option<String>,
    pub master: Option<Uuid>,
    pub members: Vec<Uuid>,
    pub fingerprint: Vec<(Uuid, i64)>,
    pub etag: String,
    pub first_start: i64,
    pub last_end: Option<i64>,
    pub recurring: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogEntry {
    pub seq: u64,
    pub href: String,
    pub etag: Option<String>,
    pub at_ms: i64,
}

#[derive(Default)]
pub struct CalendarIndex {
    pub groups: BTreeMap<String, GroupEntry>,
    pub task_uids: HashSet<String>,
    pub unrendered_uids: HashSet<String>,
    seq: u64,
    floor: u64,
    log: VecDeque<LogEntry>,
}

impl CalendarIndex {
    pub fn seq(&self) -> u64 {
        self.seq
    }

    pub fn href_for_uid(&self, uid: &str) -> Option<&str> {
        self.groups
            .values()
            .find(|group| group.uid == uid)
            .map(|group| group.href.as_str())
    }

    pub fn ctag(&self) -> String {
        ctag_for(self.groups.values().map(|g| (g.href.as_str(), g.etag.as_str())))
    }

    fn record(&mut self, href: &str, etag: Option<&str>, at_ms: i64) {
        self.seq = self.seq.saturating_add(1);
        self.log.push_back(LogEntry {
            seq: self.seq,
            href: href.to_string(),
            etag: etag.map(str::to_string),
            at_ms,
        });
    }

    fn trim(&mut self, now_ms: i64) {
        while let Some(front) = self.log.front() {
            let too_many = self.log.len() > SYNC_LOG_ENTRIES;
            let too_old = now_ms.saturating_sub(front.at_ms) > SYNC_LOG_MAX_AGE_MS;
            if !too_many && !too_old {
                break;
            }
            self.floor = front.seq;
            self.log.pop_front();
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenError {
    Invalid,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Changes {
    pub token: String,
    pub changed: Vec<(String, String)>,
    pub removed: Vec<String>,
}

pub fn format_sync_token(epoch: &str, seq: u64) -> String {
    format!("{}{}-{}", SYNC_TOKEN_PREFIX, epoch, seq)
}

pub fn parse_sync_token(token: &str) -> Option<(&str, u64)> {
    let rest = token.strip_prefix(SYNC_TOKEN_PREFIX)?;
    let (epoch, seq) = rest.split_once('-')?;
    if epoch.len() != 32 || !epoch.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
        return None;
    }
    if seq.is_empty() || seq.len() > 20 || !seq.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some((epoch, seq.parse().ok()?))
}

#[derive(Default)]
struct RenderLru {
    tick: u64,
    bytes: usize,
    entries: HashMap<(Uuid, String, String), (u64, Zeroizing<String>)>,
    order: BTreeMap<u64, (Uuid, String, String)>,
}

impl RenderLru {
    fn get(&mut self, key: &(Uuid, String, String)) -> Option<Zeroizing<String>> {
        self.tick += 1;
        let tick = self.tick;
        let (old, value) = self.entries.get_mut(key)?;
        self.order.remove(old);
        *old = tick;
        self.order.insert(tick, key.clone());
        Some(value.clone())
    }

    fn put(&mut self, key: (Uuid, String, String), value: Zeroizing<String>) {
        if value.len() > RENDER_LRU_BYTES {
            return;
        }
        self.remove(&key);
        self.tick += 1;
        self.bytes += value.len();
        self.order.insert(self.tick, key.clone());
        self.entries.insert(key, (self.tick, value));
        while self.entries.len() > RENDER_LRU_ENTRIES || self.bytes > RENDER_LRU_BYTES {
            let Some((_, oldest)) = self.order.pop_first() else {
                break;
            };
            if let Some((_, value)) = self.entries.remove(&oldest) {
                self.bytes -= value.len();
            }
        }
    }

    fn remove(&mut self, key: &(Uuid, String, String)) {
        if let Some((tick, value)) = self.entries.remove(key) {
            self.order.remove(&tick);
            self.bytes -= value.len();
        }
    }

    fn retain(&mut self, keep: impl Fn(&(Uuid, String, String)) -> bool) {
        let drop: Vec<_> = self.entries.keys().filter(|k| !keep(k)).cloned().collect();
        for key in drop {
            self.remove(&key);
        }
    }

    fn len(&self) -> usize {
        self.entries.len()
    }
}

pub struct Layout {
    pub groups: Vec<GroupEntry>,
    pub task_uids: HashSet<String>,
}

type KnownEtags<'a> = HashMap<(&'a [(Uuid, i64)], Option<&'a str>), &'a str>;

struct Candidate<'a> {
    row: &'a CachedRow,
    entry: &'a IndexEntry,
    revision: i64,
    created_ms: i64,
    updated_ms: i64,
}

pub fn layout_calendar<'a>(rows: impl IntoIterator<Item = &'a CachedRow>) -> Layout {
    let mut task_uids = HashSet::new();
    let mut buckets: BTreeMap<String, Vec<Candidate<'a>>> = BTreeMap::new();
    for row in rows {
        let RowDecode::Indexed { entry, revision } = &row.decode else {
            continue;
        };
        let stored_uid = entry.uid.as_deref().filter(|uid| !uid.is_empty());
        if entry.is_task {
            if let Some(uid) = stored_uid {
                task_uids.insert(uid.to_string());
            }
            continue;
        }
        if entry.trashed {
            continue;
        }
        let key = stored_uid
            .map(str::to_string)
            .unwrap_or_else(|| format!("{}@aster.calendar", row.id));
        let stamps = row.stamps();
        buckets.entry(key).or_default().push(Candidate {
            row,
            entry,
            revision: *revision,
            created_ms: stamps.created_ms,
            updated_ms: stamps.updated_ms,
        });
    }

    struct Draft {
        group: GroupEntry,
        name: String,
        order: (i64, Uuid),
    }

    let mut drafts: Vec<Draft> = Vec::new();
    for (uid, mut members) in buckets {
        members.sort_by_key(|c| (c.created_ms, c.row.id));
        let (masters, mut overrides): (Vec<&Candidate>, Vec<&Candidate>) =
            members.iter().partition(|c| c.entry.recurrence_id.is_none());
        overrides.sort_by(|a, b| {
            a.entry
                .recurrence_id
                .cmp(&b.entry.recurrence_id)
                .then(b.revision.cmp(&a.revision))
                .then(b.updated_ms.cmp(&a.updated_ms))
                .then(b.row.id.cmp(&a.row.id))
        });
        overrides.dedup_by(|later, kept| later.entry.recurrence_id == kept.entry.recurrence_id);

        let canonical = masters.first().copied();
        let mut group_members: Vec<&Candidate> = canonical.into_iter().collect();
        group_members.extend(overrides.iter().copied());
        if let Some(source) = canonical.or_else(|| overrides.iter().copied().min_by_key(|c| (c.created_ms, c.row.id))) {
            drafts.push(build_draft(&uid, source, canonical, &group_members));
        }
        for &duplicate in masters.iter().skip(1) {
            let dup_uid = format!("{}@dup.aster.calendar", duplicate.row.id);
            drafts.push(build_draft(&dup_uid, duplicate, Some(duplicate), &[duplicate]));
        }
    }

    fn build_draft(uid: &str, source: &Candidate, master: Option<&Candidate>, members: &[&Candidate]) -> Draft {
        let stored = source.entry.uid.as_deref().unwrap_or("");
        let name = source
            .entry
            .dav_name
            .as_deref()
            .filter(|name| valid_object_name(name))
            .map(str::to_string)
            .unwrap_or_else(|| derived_name(uid));
        let recurring = members.iter().any(|c| c.entry.recurring);
        Draft {
            group: GroupEntry {
                href: String::new(),
                uid: uid.to_string(),
                uid_override: (stored != uid).then(|| uid.to_string()),
                master: master.map(|c| c.row.id),
                members: members.iter().map(|c| c.row.id).collect(),
                fingerprint: members.iter().map(|c| (c.row.id, c.row.version)).collect(),
                etag: String::new(),
                first_start: members.iter().map(|c| c.entry.starts_ms).min().unwrap_or(0),
                last_end: if recurring {
                    None
                } else {
                    members.iter().map(|c| c.entry.ends_ms).max()
                },
                recurring,
            },
            name,
            order: (source.created_ms, source.row.id),
        }
    }

    drafts.sort_by_key(|d| d.order);
    let mut taken: HashSet<String> = HashSet::new();
    let mut groups = Vec::with_capacity(drafts.len());
    for mut draft in drafts {
        let mut href = draft.name;
        let mut attempt = 0u32;
        while taken.contains(&href) {
            let seed = if attempt == 0 {
                draft.order.1.to_string()
            } else {
                format!("{}-{}", draft.order.1, attempt)
            };
            href = hashed_name(&seed);
            attempt += 1;
        }
        taken.insert(href.clone());
        draft.group.href = href;
        groups.push(draft.group);
    }
    Layout { groups, task_uids }
}

pub struct RenderJob {
    pub calendar_id: Uuid,
    pub group: GroupEntry,
    pub rows: Vec<CachedRow>,
}

pub struct RenderOutcome {
    pub calendar_id: Uuid,
    pub href: String,
    pub fingerprint: Vec<(Uuid, i64)>,
    pub rendered: Option<Zeroizing<String>>,
}

pub fn render_job(ring: &CalendarKeyring, codec: &dyn CalendarCodec, job: &RenderJob) -> RenderOutcome {
    let opened: Result<Vec<SecretBlob>, _> = job.rows.iter().map(|row| row.open(ring)).collect();
    let rendered = opened.ok().and_then(|blobs| {
        let refs: Vec<&BlobMap> = blobs.iter().map(|b| &**b).collect();
        let stamps: Vec<RowStamps> = job.rows.iter().map(CachedRow::stamps).collect();
        codec.render(&refs, job.group.uid_override.as_deref(), &stamps).ok()
    });
    RenderOutcome {
        calendar_id: job.calendar_id,
        href: job.group.href.clone(),
        fingerprint: job.group.fingerprint.clone(),
        rendered,
    }
}

pub struct ReindexPlan {
    layouts: Vec<(Uuid, Layout)>,
    pub jobs: Vec<RenderJob>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ApplyStats {
    pub upserted: usize,
    pub removed: usize,
    pub skipped: usize,
    pub undecryptable: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Floor {
    format: u8,
    revision: i64,
}

#[derive(Default)]
struct Floors(HashMap<Uuid, Floor>);

impl Floors {
    fn admits(&self, id: &Uuid, format: u8, revision: Option<i64>) -> bool {
        match self.0.get(id) {
            Some(floor) => format >= floor.format && revision.is_none_or(|r| r >= floor.revision),
            None => true,
        }
    }

    fn raise(&mut self, id: Uuid, format: u8, revision: Option<i64>) {
        let floor = self.0.entry(id).or_insert(Floor {
            format,
            revision: i64::MIN,
        });
        floor.format = floor.format.max(format);
        if let Some(revision) = revision {
            floor.revision = floor.revision.max(revision);
        }
    }

    fn prune<V>(&mut self, live: &HashMap<Uuid, V>) {
        if self.0.len() > MAX_FLOORS {
            self.0.retain(|id, _| live.contains_key(id));
        }
    }
}

fn event_trust(row: &CachedRow) -> Option<(u8, Option<i64>)> {
    let revision = match &row.decode {
        RowDecode::Indexed { revision, .. } => Some(*revision),
        RowDecode::Unsupported => None,
        RowDecode::Pending | RowDecode::Undecryptable => return None,
    };
    Some((blob_format(&row.encrypted_blob)?, revision))
}

pub struct CalendarCache {
    epoch: String,
    rows: HashMap<Uuid, CachedRow>,
    calendars: HashMap<Uuid, CachedCalendar>,
    index: HashMap<Uuid, CalendarIndex>,
    dirty: HashSet<Uuid>,
    lru: RenderLru,
    events_cursor: Option<SyncCursor>,
    calendars_cursor: Option<SyncCursor>,
    last_sync_ms: Option<i64>,
    event_floors: Floors,
    calendar_floors: Floors,
    pq_seen: bool,
}

impl Default for CalendarCache {
    fn default() -> Self {
        Self::new()
    }
}

impl CalendarCache {
    pub fn new() -> Self {
        Self {
            epoch: new_epoch(),
            rows: HashMap::new(),
            calendars: HashMap::new(),
            index: HashMap::new(),
            dirty: HashSet::new(),
            lru: RenderLru::default(),
            events_cursor: None,
            calendars_cursor: None,
            last_sync_ms: None,
            event_floors: Floors::default(),
            calendar_floors: Floors::default(),
            pq_seen: false,
        }
    }

    pub fn pq_seen(&self) -> bool {
        self.pq_seen
    }

    #[cfg(test)]
    pub(crate) fn note_pq_for_test(&mut self) {
        self.pq_seen = true;
    }

    pub fn wipe(&mut self) {
        *self = Self::new();
    }

    pub fn rebuild(&mut self) {
        let event_floors = std::mem::take(&mut self.event_floors);
        let calendar_floors = std::mem::take(&mut self.calendar_floors);
        let pq_seen = self.pq_seen;
        *self = Self::new();
        self.event_floors = event_floors;
        self.calendar_floors = calendar_floors;
        self.pq_seen = pq_seen;
    }

    pub fn epoch(&self) -> &str {
        &self.epoch
    }

    pub fn calendar_epoch(&self, calendar_id: &Uuid) -> String {
        let mut hasher = Sha256::new();
        hasher.update(b"aster-caldav-sync-token");
        hasher.update(self.epoch.as_bytes());
        hasher.update(calendar_id.as_bytes());
        hasher.finalize()[..16].iter().map(|b| format!("{:02x}", b)).collect()
    }

    pub fn events_cursor(&self) -> Option<&SyncCursor> {
        self.events_cursor.as_ref()
    }

    pub fn calendars_cursor(&self) -> Option<&SyncCursor> {
        self.calendars_cursor.as_ref()
    }

    pub fn set_events_cursor(&mut self, cursor: Option<SyncCursor>) {
        self.events_cursor = cursor;
    }

    pub fn set_calendars_cursor(&mut self, cursor: Option<SyncCursor>) {
        self.calendars_cursor = cursor;
    }

    pub fn reset_cursors(&mut self) {
        self.calendars_cursor = None;
        self.events_cursor = None;
    }

    pub fn last_sync_ms(&self) -> Option<i64> {
        self.last_sync_ms
    }

    pub fn mark_synced(&mut self, at_ms: i64) {
        self.last_sync_ms = Some(at_ms);
    }

    pub fn row(&self, id: &Uuid) -> Option<&CachedRow> {
        self.rows.get(id)
    }

    pub fn has_unreadable_events(&self, calendar_id: &Uuid) -> bool {
        self.index
            .get(calendar_id)
            .is_some_and(|index| !index.unrendered_uids.is_empty())
            || self
                .rows
                .values()
                .any(|row| row.calendar_id == *calendar_id && row.entry().is_none())
    }

    pub fn row_count(&self) -> usize {
        self.rows.len()
    }

    pub fn calendar(&self, id: &Uuid) -> Option<&CachedCalendar> {
        self.calendars.get(id)
    }

    pub fn calendar_ids(&self) -> Vec<Uuid> {
        let mut ids: Vec<Uuid> = self.calendars.keys().copied().collect();
        ids.sort();
        ids
    }

    pub fn index(&self, calendar_id: &Uuid) -> Option<&CalendarIndex> {
        self.index.get(calendar_id)
    }

    pub fn group(&self, calendar_id: &Uuid, href: &str) -> Option<&GroupEntry> {
        self.index.get(calendar_id)?.groups.get(href)
    }

    pub fn task_rows(&self, calendar_id: &Uuid) -> Vec<CachedRow> {
        self.rows
            .values()
            .filter(|row| row.calendar_id == *calendar_id)
            .filter(|row| row.entry().is_some_and(|entry| entry.is_task && !entry.trashed))
            .cloned()
            .collect()
    }

    pub fn uid_reserved(&self, calendar_id: &Uuid, uid: &str) -> bool {
        self.index
            .get(calendar_id)
            .map(|index| index.task_uids.contains(uid) || index.unrendered_uids.contains(uid))
            .unwrap_or(false)
    }

    pub fn uid_rows(&self, calendar_id: &Uuid, uid: &str) -> Vec<CachedRow> {
        self.rows
            .values()
            .filter(|row| {
                row.calendar_id == *calendar_id
                    && row
                        .entry()
                        .is_some_and(|e| !e.is_task && !e.trashed && e.uid.as_deref() == Some(uid))
            })
            .cloned()
            .collect()
    }

    pub fn ctag(&self, calendar_id: &Uuid) -> Option<String> {
        self.index.get(calendar_id).map(CalendarIndex::ctag)
    }

    pub fn sync_token(&self, calendar_id: &Uuid) -> Option<String> {
        self.index
            .get(calendar_id)
            .map(|index| format_sync_token(&self.calendar_epoch(calendar_id), index.seq))
    }

    pub fn undecryptable_count(&self) -> usize {
        self.rows
            .values()
            .filter(|row| row.decode == RowDecode::Undecryptable)
            .count()
            + self.calendars.values().filter(|c| !c.readable).count()
    }

    pub fn undecryptable_rows(&self) -> Vec<CachedRow> {
        self.rows
            .values()
            .filter(|row| row.decode == RowDecode::Undecryptable)
            .cloned()
            .collect()
    }

    pub fn reopen_calendars(&mut self, ring: &CalendarKeyring) -> usize {
        let mut recovered = 0;
        for calendar in self.calendars.values_mut().filter(|c| !c.readable) {
            let Ok(blob) = calendar.open(ring) else {
                continue;
            };
            calendar.name = blob
                .get("name")
                .and_then(|v| v.as_str())
                .map(|v| Zeroizing::new(v.to_string()));
            calendar.color = blob.get("color").and_then(|v| v.as_str()).map(str::to_string);
            calendar.readable = true;
            self.dirty.insert(calendar.id);
            recovered += 1;
        }
        recovered
    }

    pub fn dirty_calendars(&self) -> usize {
        self.dirty.len()
    }

    pub fn is_stale_cursor(cursor: Option<&SyncCursor>, now_ms: i64) -> bool {
        match cursor.and_then(|c| c.age_ms(now_ms)) {
            Some(age) => age > CURSOR_MAX_AGE_MS,
            None => true,
        }
    }

    pub fn apply_calendars(&mut self, upserts: Vec<CachedCalendar>, deletes: &[(Uuid, i64)]) -> ApplyStats {
        let mut stats = ApplyStats::default();
        for (id, version) in deletes {
            if self.calendars.get(id).map(|c| c.version > *version).unwrap_or(false) {
                stats.skipped += 1;
                continue;
            }
            if self.remove_calendar(id) {
                stats.removed += 1;
            }
        }
        for calendar in upserts {
            if blob_format(&calendar.encrypted_blob) == Some(FORMAT_V3) {
                self.pq_seen = true;
            }
            if self.calendars.get(&calendar.id).map(|c| calendar.version < c.version).unwrap_or(false) {
                stats.skipped += 1;
                continue;
            }
            if let Some(format) = calendar.format {
                if !self.calendar_floors.admits(&calendar.id, format, Some(calendar.revision)) {
                    stats.skipped += 1;
                    continue;
                }
                self.calendar_floors.raise(calendar.id, format, Some(calendar.revision));
            }
            if !calendar.readable {
                stats.undecryptable += 1;
            }
            self.dirty.insert(calendar.id);
            self.index.entry(calendar.id).or_default();
            self.calendars.insert(calendar.id, calendar);
            stats.upserted += 1;
        }
        self.calendar_floors.prune(&self.calendars);
        stats
    }

    fn remove_calendar(&mut self, id: &Uuid) -> bool {
        let existed = self.calendars.remove(id).is_some();
        self.index.remove(id);
        self.dirty.remove(id);
        self.rows.retain(|_, row| row.calendar_id != *id);
        self.lru.retain(|key| key.0 != *id);
        existed
    }

    pub fn retain_calendars(&mut self, seen: &HashSet<Uuid>) -> usize {
        let gone: Vec<Uuid> = self.calendars.keys().filter(|id| !seen.contains(id)).copied().collect();
        for id in &gone {
            self.remove_calendar(id);
        }
        gone.len()
    }

    pub fn split_event_rows(&self, rows: Vec<EventRow>) -> (Vec<CachedRow>, Vec<(Uuid, i64)>, usize) {
        let mut upserts = Vec::new();
        let mut deletes = Vec::new();
        let mut skipped = 0;
        for row in rows {
            let local = self.rows.get(&row.id).map(|r| r.version);
            if local.map(|v| row.version < v).unwrap_or(false) {
                skipped += 1;
                continue;
            }
            if row.deleted {
                deletes.push((row.id, row.version));
                continue;
            }
            match CachedRow::from_event(row) {
                Some(cached) => upserts.push(cached),
                None => skipped += 1,
            }
        }
        (upserts, deletes, skipped)
    }

    pub fn apply_events(&mut self, upserts: Vec<CachedRow>, deletes: &[(Uuid, i64)]) -> ApplyStats {
        let mut stats = ApplyStats::default();
        for (id, version) in deletes {
            match self.rows.get(id) {
                Some(local) if local.version > *version => stats.skipped += 1,
                Some(_) => {
                    if let Some(old) = self.rows.remove(id) {
                        self.dirty.insert(old.calendar_id);
                        stats.removed += 1;
                    }
                }
                None => {}
            }
        }
        for row in upserts {
            if blob_format(&row.encrypted_blob) == Some(FORMAT_V3) {
                self.pq_seen = true;
            }
            if row.decode == RowDecode::Pending {
                stats.skipped += 1;
                continue;
            }
            if let Some(local) = self.rows.get(&row.id) {
                if row.version < local.version {
                    stats.skipped += 1;
                    continue;
                }
            }
            if let Some((format, revision)) = event_trust(&row) {
                if !self.event_floors.admits(&row.id, format, revision) {
                    stats.skipped += 1;
                    continue;
                }
                self.event_floors.raise(row.id, format, revision);
            }
            if let Some(local) = self.rows.get(&row.id) {
                self.dirty.insert(local.calendar_id);
            }
            if row.decode == RowDecode::Undecryptable {
                stats.undecryptable += 1;
            }
            self.dirty.insert(row.calendar_id);
            self.rows.insert(row.id, row);
            stats.upserted += 1;
        }
        self.event_floors.prune(&self.rows);
        stats
    }

    pub fn retain_events(&mut self, seen: &HashSet<Uuid>) -> usize {
        let gone: Vec<Uuid> = self.rows.keys().filter(|id| !seen.contains(id)).copied().collect();
        for id in &gone {
            if let Some(row) = self.rows.remove(id) {
                self.dirty.insert(row.calendar_id);
            }
        }
        gone.len()
    }

    pub fn mark_all_dirty(&mut self) {
        self.dirty.extend(self.calendars.keys().copied());
    }

    pub fn plan_reindex(&self) -> ReindexPlan {
        let mut by_calendar: HashMap<Uuid, Vec<&CachedRow>> = HashMap::new();
        for row in self.rows.values() {
            if self.dirty.contains(&row.calendar_id) {
                by_calendar.entry(row.calendar_id).or_default().push(row);
            }
        }
        let mut dirty: Vec<Uuid> = self.dirty.iter().copied().collect();
        dirty.sort();
        let mut layouts = Vec::new();
        let mut jobs = Vec::new();
        for calendar_id in dirty {
            if !self.calendars.contains_key(&calendar_id) {
                continue;
            }
            let rows = by_calendar.remove(&calendar_id).unwrap_or_default();
            let mut layout = layout_calendar(rows);
            let known: KnownEtags<'_> = self
                .index
                .get(&calendar_id)
                .map(|index| {
                    index
                        .groups
                        .values()
                        .map(|g| ((g.fingerprint.as_slice(), g.uid_override.as_deref()), g.etag.as_str()))
                        .collect()
                })
                .unwrap_or_default();
            for group in layout.groups.iter_mut() {
                if let Some(etag) = known.get(&(group.fingerprint.as_slice(), group.uid_override.as_deref())) {
                    group.etag = etag.to_string();
                    continue;
                }
                let rows: Vec<CachedRow> = group
                    .members
                    .iter()
                    .filter_map(|id| self.rows.get(id).cloned())
                    .collect();
                jobs.push(RenderJob {
                    calendar_id,
                    group: group.clone(),
                    rows,
                });
            }
            layouts.push((calendar_id, layout));
        }
        ReindexPlan { layouts, jobs }
    }

    pub fn install_reindex(&mut self, plan: ReindexPlan, outcomes: Vec<RenderOutcome>, now_ms: i64) {
        let mut rendered: HashMap<(Uuid, String), RenderOutcome> = outcomes
            .into_iter()
            .map(|o| ((o.calendar_id, o.href.clone()), o))
            .collect();
        for (calendar_id, layout) in plan.layouts {
            if !self.calendars.contains_key(&calendar_id) {
                continue;
            }
            let current = layout.groups.iter().all(|group| {
                group
                    .fingerprint
                    .iter()
                    .all(|(id, version)| self.rows.get(id).map(|r| r.version) == Some(*version))
            });
            if !current {
                continue;
            }
            let mut groups = BTreeMap::new();
            let mut unrendered_uids = HashSet::new();
            let mut failed_hrefs = HashSet::new();
            let mut stale_render = false;
            for mut group in layout.groups {
                if group.etag.is_empty() {
                    let Some(outcome) = rendered.remove(&(calendar_id, group.href.clone())) else {
                        failed_hrefs.insert(group.href.clone());
                        stale_render = true;
                        continue;
                    };
                    if outcome.fingerprint != group.fingerprint {
                        failed_hrefs.insert(group.href.clone());
                        stale_render = true;
                        continue;
                    }
                    let Some(ics) = outcome.rendered else {
                        unrendered_uids.insert(group.uid.clone());
                        failed_hrefs.insert(group.href.clone());
                        continue;
                    };
                    group.etag = etag_for(&ics);
                    self.lru.put((calendar_id, group.href.clone(), group.etag.clone()), ics);
                }
                groups.insert(group.href.clone(), group);
            }
            self.hold_unreadable_groups(calendar_id, &mut groups, &failed_hrefs);
            let index = self.index.entry(calendar_id).or_default();
            let old = std::mem::take(&mut index.groups);
            for (href, group) in &groups {
                if old.get(href).map(|g| g.etag != group.etag).unwrap_or(true) {
                    index.record(href, Some(&group.etag), now_ms);
                }
            }
            for href in old.keys() {
                if !groups.contains_key(href) {
                    index.record(href, None, now_ms);
                }
            }
            index.trim(now_ms);
            index.groups = groups;
            index.task_uids = layout.task_uids;
            if !unrendered_uids.is_empty() {
                tracing::warn!(
                    kind = "caldav_render",
                    objects = unrendered_uids.len(),
                    "calendar objects could not be rendered"
                );
            }
            index.unrendered_uids = unrendered_uids;
            let live: HashSet<(String, String)> = index
                .groups
                .values()
                .map(|g| (g.href.clone(), g.etag.clone()))
                .collect();
            self.lru
                .retain(|key| key.0 != calendar_id || live.contains(&(key.1.clone(), key.2.clone())));
            if !stale_render {
                self.dirty.remove(&calendar_id);
            }
        }
    }

    fn hold_unreadable_groups(
        &self,
        calendar_id: Uuid,
        groups: &mut BTreeMap<String, GroupEntry>,
        failed_hrefs: &HashSet<String>,
    ) {
        let Some(previous) = self.index.get(&calendar_id) else {
            return;
        };
        let live_uids: HashSet<&str> = groups.values().map(|g| g.uid.as_str()).collect();
        let held: Vec<GroupEntry> = previous
            .groups
            .iter()
            .filter(|(href, group)| {
                if groups.contains_key(*href) || live_uids.contains(group.uid.as_str()) {
                    return false;
                }
                failed_hrefs.contains(*href)
                    || group.members.iter().any(|id| {
                        self.rows
                            .get(id)
                            .is_some_and(|row| row.calendar_id == calendar_id && row.entry().is_none())
                    })
            })
            .map(|(_, group)| group.clone())
            .collect();
        for group in held {
            groups.insert(group.href.clone(), group);
        }
    }

    pub fn reindex(&mut self, ring: &CalendarKeyring, codec: &dyn CalendarCodec, now_ms: i64) {
        let plan = self.plan_reindex();
        let outcomes = plan.jobs.iter().map(|job| render_job(ring, codec, job)).collect();
        self.install_reindex(plan, outcomes, now_ms);
    }

    pub fn cached_render(&mut self, calendar_id: Uuid, href: &str, etag: &str) -> Option<Zeroizing<String>> {
        self.lru.get(&(calendar_id, href.to_string(), etag.to_string()))
    }

    pub fn store_render(&mut self, calendar_id: Uuid, href: &str, etag: &str, ics: Zeroizing<String>) {
        self.lru.put((calendar_id, href.to_string(), etag.to_string()), ics);
    }

    pub fn render_cache_len(&self) -> usize {
        self.lru.len()
    }

    #[cfg(test)]
    pub fn forget_renders(&mut self) {
        self.lru = RenderLru::default();
    }

    pub fn change_log(&self, calendar_id: &Uuid, token: &str) -> Result<Vec<(u64, String)>, TokenError> {
        let index = self.index.get(calendar_id).ok_or(TokenError::Invalid)?;
        let (epoch, seq) = parse_sync_token(token).ok_or(TokenError::Invalid)?;
        if epoch != self.calendar_epoch(calendar_id) || seq > index.seq || seq < index.floor {
            return Err(TokenError::Invalid);
        }
        Ok(index
            .log
            .iter()
            .filter(|entry| entry.seq > seq)
            .map(|entry| (entry.seq, entry.href.clone()))
            .collect())
    }

    pub fn first_page(&self, calendar_id: &Uuid, limit: usize) -> Result<Option<Changes>, TokenError> {
        let index = self.index.get(calendar_id).ok_or(TokenError::Invalid)?;
        let mut last: HashMap<&str, u64> = HashMap::with_capacity(index.log.len());
        for entry in &index.log {
            last.insert(entry.href.as_str(), entry.seq);
        }
        let floor = index.floor;
        let mut ordered: Vec<(u64, &GroupEntry)> = index
            .groups
            .values()
            .map(|group| {
                let seq = last.get(group.href.as_str()).copied().filter(|seq| *seq > floor).unwrap_or(floor);
                (seq, group)
            })
            .collect();
        ordered.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.href.cmp(&b.1.href)));
        let settled = ordered.iter().take_while(|(seq, _)| *seq <= floor).count();
        if settled > limit {
            return Ok(None);
        }
        ordered.truncate(limit);
        let cut = ordered.last().map(|(seq, _)| *seq).unwrap_or(floor);
        Ok(Some(Changes {
            token: format_sync_token(&self.calendar_epoch(calendar_id), cut),
            changed: ordered
                .into_iter()
                .map(|(_, group)| (group.href.clone(), group.etag.clone()))
                .collect(),
            removed: Vec::new(),
        }))
    }

    pub fn changes_since(&self, calendar_id: &Uuid, token: Option<&str>) -> Result<Changes, TokenError> {
        let index = self.index.get(calendar_id).ok_or(TokenError::Invalid)?;
        let current = format_sync_token(&self.calendar_epoch(calendar_id), index.seq);
        let Some(token) = token.filter(|t| !t.is_empty()) else {
            return Ok(Changes {
                token: current,
                changed: index
                    .groups
                    .values()
                    .map(|g| (g.href.clone(), g.etag.clone()))
                    .collect(),
                removed: Vec::new(),
            });
        };
        let (epoch, seq) = parse_sync_token(token).ok_or(TokenError::Invalid)?;
        if epoch != self.calendar_epoch(calendar_id) || seq > index.seq || seq < index.floor {
            return Err(TokenError::Invalid);
        }
        let mut touched: Vec<&str> = index
            .log
            .iter()
            .filter(|entry| entry.seq > seq)
            .map(|entry| entry.href.as_str())
            .collect();
        touched.sort_unstable();
        touched.dedup();
        let mut changed = Vec::new();
        let mut removed = Vec::new();
        for href in touched {
            match index.groups.get(href) {
                Some(group) => changed.push((href.to_string(), group.etag.clone())),
                None => removed.push(href.to_string()),
            }
        }
        Ok(Changes {
            token: current,
            changed,
            removed,
        })
    }
}

#[derive(Default)]
pub struct Freshness {
    gate: tokio::sync::Mutex<Option<(Instant, u64)>>,
    revision: std::sync::atomic::AtomicU64,
}

impl Freshness {
    pub async fn ensure_fresh<F, Fut, E>(&self, max_age: Duration, run: F) -> Result<bool, E>
    where
        F: FnOnce() -> Fut,
        Fut: std::future::Future<Output = Result<(), E>>,
    {
        let mut last = self.gate.lock().await;
        let revision = self.revision.load(std::sync::atomic::Ordering::SeqCst);
        if last.is_some_and(|(at, synced)| synced == revision && at.elapsed() < max_age) {
            return Ok(false);
        }
        match run().await {
            Ok(()) => {
                *last = Some((Instant::now(), revision));
                Ok(true)
            }
            Err(error) => {
                *last = None;
                Err(error)
            }
        }
    }

    pub async fn invalidate(&self) {
        self.revision.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    }
}

#[derive(Debug)]
pub enum SyncFailure {
    Unavailable,
    Revoked,
    Retryable { retry_after: Option<u64> },
    Api(CalendarApiError),
    Stopped,
}

impl std::fmt::Display for SyncFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SyncFailure::Unavailable => f.write_str("calendar service is not available"),
            SyncFailure::Revoked => f.write_str("bridge access is not available on this plan"),
            SyncFailure::Retryable { .. } => f.write_str("calendar sync will retry"),
            SyncFailure::Api(error) => write!(f, "{}", error),
            SyncFailure::Stopped => f.write_str("calendar sync stopped"),
        }
    }
}

impl std::error::Error for SyncFailure {}

impl From<CalendarApiError> for SyncFailure {
    fn from(error: CalendarApiError) -> Self {
        match error {
            CalendarApiError::Unavailable => SyncFailure::Unavailable,
            CalendarApiError::Revoked => SyncFailure::Revoked,
            CalendarApiError::Retryable { retry_after } => SyncFailure::Retryable { retry_after },
            other => SyncFailure::Api(other),
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SyncReport {
    pub calendars: ApplyStats,
    pub events: ApplyStats,
    pub rebuilt: bool,
    pub undecryptable: usize,
}

impl SyncReport {
    pub fn needs_key_refresh(&self) -> bool {
        self.calendars.undecryptable + self.events.undecryptable > 0
    }
}

#[derive(Debug, Default)]
struct Backoff {
    until: Option<Instant>,
    failures: u32,
    revoked: bool,
}

impl Backoff {
    fn active(&self, now: Instant) -> Option<SyncFailure> {
        let until = self.until?;
        if now >= until {
            return None;
        }
        if self.revoked {
            return Some(SyncFailure::Revoked);
        }
        let left = until.saturating_duration_since(now).as_secs().max(1);
        Some(SyncFailure::Retryable { retry_after: Some(left) })
    }

    fn record(&mut self, failure: &SyncFailure, now: Instant) {
        self.failures = self.failures.saturating_add(1);
        let shift = self.failures.saturating_sub(1).min(16);
        let mut wait = BACKOFF_FIRST.saturating_mul(1u32 << shift).min(BACKOFF_MAX);
        self.revoked = matches!(failure, SyncFailure::Revoked);
        match failure {
            SyncFailure::Revoked => wait = wait.max(BACKOFF_REVOKED),
            SyncFailure::Retryable { retry_after: Some(secs) } => {
                wait = wait.max(Duration::from_secs((*secs).min(RETRY_AFTER_MAX_SECS)));
            }
            _ => {}
        }
        self.until = Some(now + wait);
    }

    fn clear(&mut self) {
        *self = Backoff::default();
    }
}

pub struct CalendarSync {
    pub cache: tokio::sync::RwLock<CalendarCache>,
    pub freshness: Freshness,
    run: tokio::sync::Mutex<()>,
    backoff: std::sync::Mutex<Backoff>,
}

impl Default for CalendarSync {
    fn default() -> Self {
        Self::new()
    }
}

pub async fn decode_chunked(
    ring: &Arc<CalendarKeyring>,
    codec: &Arc<dyn CalendarCodec>,
    rows: Vec<CachedRow>,
) -> Result<Vec<CachedRow>, SyncFailure> {
    let mut out = Vec::with_capacity(rows.len());
    let mut rest = rows;
    while !rest.is_empty() {
        let tail = rest.split_off(rest.len().min(DECRYPT_CHUNK_ROWS));
        let chunk = std::mem::replace(&mut rest, tail);
        let ring = ring.clone();
        let codec = codec.clone();
        let decoded = tokio::task::spawn_blocking(move || {
            let mut chunk = chunk;
            decode_event_rows(&ring, codec.as_ref(), &mut chunk);
            chunk
        })
        .await
        .map_err(|_| SyncFailure::Stopped)?;
        out.extend(decoded);
    }
    Ok(out)
}

pub async fn render_chunked(
    ring: &Arc<CalendarKeyring>,
    codec: &Arc<dyn CalendarCodec>,
    jobs: Vec<RenderJob>,
) -> Result<Vec<RenderOutcome>, SyncFailure> {
    let mut out = Vec::with_capacity(jobs.len());
    let mut rest = jobs;
    while !rest.is_empty() {
        let tail = rest.split_off(rest.len().min(DECRYPT_CHUNK_ROWS));
        let chunk = std::mem::replace(&mut rest, tail);
        let ring = ring.clone();
        let codec = codec.clone();
        let rendered = tokio::task::spawn_blocking(move || {
            chunk
                .iter()
                .map(|job| render_job(&ring, codec.as_ref(), job))
                .collect::<Vec<_>>()
        })
        .await
        .map_err(|_| SyncFailure::Stopped)?;
        out.extend(rendered);
    }
    Ok(out)
}

impl CalendarSync {
    pub fn new() -> Self {
        Self {
            cache: tokio::sync::RwLock::new(CalendarCache::new()),
            freshness: Freshness::default(),
            run: tokio::sync::Mutex::new(()),
            backoff: std::sync::Mutex::new(Backoff::default()),
        }
    }

    pub async fn wipe(&self) {
        let mut gate = self.freshness.gate.lock().await;
        let _running = self.run.lock().await;
        self.cache.write().await.wipe();
        *gate = None;
        self.backoff_state().clear();
    }

    fn backoff_state(&self) -> std::sync::MutexGuard<'_, Backoff> {
        self.backoff.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    pub async fn ensure_fresh(
        &self,
        api: &ApiClient,
        access_token: &str,
        ring: Arc<CalendarKeyring>,
        codec: Arc<dyn CalendarCodec>,
    ) -> Result<bool, SyncFailure> {
        if let Some(failure) = self.backoff_state().active(Instant::now()) {
            return Err(failure);
        }
        self.refresh_now(api, access_token, ring, codec).await
    }

    pub async fn refresh_now(
        &self,
        api: &ApiClient,
        access_token: &str,
        ring: Arc<CalendarKeyring>,
        codec: Arc<dyn CalendarCodec>,
    ) -> Result<bool, SyncFailure> {
        let result = self
            .freshness
            .ensure_fresh(FRESH_MAX_AGE, || async {
                self.sync_round(api, access_token, ring, codec).await.map(|_| ())
            })
            .await;
        match &result {
            Ok(true) => self.backoff_state().clear(),
            Ok(false) => {}
            Err(failure) => self.backoff_state().record(failure, Instant::now()),
        }
        if matches!(result, Err(SyncFailure::Revoked)) {
            let _running = self.run.lock().await;
            self.cache.write().await.wipe();
        }
        result
    }

    pub async fn sync_round(
        &self,
        api: &ApiClient,
        access_token: &str,
        ring: Arc<CalendarKeyring>,
        codec: Arc<dyn CalendarCodec>,
    ) -> Result<SyncReport, SyncFailure> {
        let _running = self.run.lock().await;
        let mut report = SyncReport::default();
        match self.pull(api, access_token, &ring, &codec, &mut report).await {
            Err(SyncFailure::Api(error)) if error.needs_rebuild() => {
                tracing::debug!(kind = "calendar_sync", "delta refused, running a full sync");
                self.cache.write().await.reset_cursors();
                report = SyncReport {
                    rebuilt: true,
                    ..SyncReport::default()
                };
                self.pull(api, access_token, &ring, &codec, &mut report).await?;
            }
            other => other?,
        }
        let mut plan = self.cache.read().await.plan_reindex();
        let jobs = std::mem::take(&mut plan.jobs);
        let outcomes = render_chunked(&ring, &codec, jobs).await?;
        let mut cache = self.cache.write().await;
        let now = now_ms();
        cache.install_reindex(plan, outcomes, now);
        cache.mark_synced(now);
        report.undecryptable = cache.undecryptable_count();
        tracing::debug!(
            kind = "calendar_sync",
            calendars = report.calendars.upserted,
            events = report.events.upserted,
            removed = report.events.removed,
            undecryptable = report.undecryptable,
            "calendar sync round"
        );
        Ok(report)
    }

    async fn pull(
        &self,
        api: &ApiClient,
        access_token: &str,
        ring: &Arc<CalendarKeyring>,
        codec: &Arc<dyn CalendarCodec>,
        report: &mut SyncReport,
    ) -> Result<(), SyncFailure> {
        self.pull_calendars(api, access_token, ring, report).await?;
        let (cursor, stale) = {
            let cache = self.cache.read().await;
            let cursor = cache.events_cursor().cloned();
            let stale = CalendarCache::is_stale_cursor(cursor.as_ref(), now_ms());
            (cursor, stale)
        };
        match cursor {
            Some(cursor) if !stale => self.pull_event_delta(api, access_token, ring, codec, cursor, report).await,
            _ => self.pull_all_events(api, access_token, ring, codec, report).await,
        }
    }

    async fn pull_calendars(
        &self,
        api: &ApiClient,
        access_token: &str,
        ring: &Arc<CalendarKeyring>,
        report: &mut SyncReport,
    ) -> Result<(), SyncFailure> {
        let (mut cursor, full) = {
            let cache = self.cache.read().await;
            let cursor = cache.calendars_cursor().cloned();
            let full = CalendarCache::is_stale_cursor(cursor.as_ref(), now_ms());
            (if full { None } else { cursor }, full)
        };
        let mut seen = HashSet::new();
        for _ in 0..MAX_DELTA_PAGES {
            let page = api.calendar_list_calendars(access_token, cursor.as_ref()).await?;
            let next = SyncCursor::after_calendar_page(&page);
            if page.has_more && next.as_ref().is_none_or(|n| Some(n) == cursor.as_ref()) {
                return Err(SyncFailure::Retryable { retry_after: None });
            }
            let mut upserts = Vec::new();
            let mut deletes = Vec::new();
            for row in page.calendars {
                seen.insert(row.id);
                if row.deleted {
                    deletes.push((row.id, row.version));
                } else if let Some(calendar) = CachedCalendar::from_row(ring, row) {
                    upserts.push(calendar);
                }
            }
            let mut cache = self.cache.write().await;
            let stats = cache.apply_calendars(upserts, &deletes);
            report.calendars.upserted += stats.upserted;
            report.calendars.removed += stats.removed;
            report.calendars.skipped += stats.skipped;
            report.calendars.undecryptable += stats.undecryptable;
            if full && !page.has_more {
                report.calendars.removed += cache.retain_calendars(&seen);
            }
            if next.is_some() {
                cache.set_calendars_cursor(next.clone());
            }
            if !page.has_more || next.is_none() {
                return Ok(());
            }
            cursor = next;
        }
        Ok(())
    }

    async fn apply_event_page(
        &self,
        ring: &Arc<CalendarKeyring>,
        codec: &Arc<dyn CalendarCodec>,
        rows: Vec<EventRow>,
        report: &mut SyncReport,
    ) -> Result<(), SyncFailure> {
        let (upserts, deletes, skipped) = self.cache.read().await.split_event_rows(rows);
        let decoded = decode_chunked(ring, codec, upserts).await?;
        let stats = self.cache.write().await.apply_events(decoded, &deletes);
        report.events.upserted += stats.upserted;
        report.events.removed += stats.removed;
        report.events.skipped += stats.skipped + skipped;
        report.events.undecryptable += stats.undecryptable;
        Ok(())
    }

    async fn pull_event_delta(
        &self,
        api: &ApiClient,
        access_token: &str,
        ring: &Arc<CalendarKeyring>,
        codec: &Arc<dyn CalendarCodec>,
        mut cursor: SyncCursor,
        report: &mut SyncReport,
    ) -> Result<(), SyncFailure> {
        for _ in 0..MAX_DELTA_PAGES {
            let page = api.calendar_list_events_delta(access_token, &cursor).await?;
            let next = SyncCursor::after_event_page(&page);
            let has_more = page.has_more;
            if has_more && next.as_ref().is_none_or(|n| *n == cursor) {
                return Err(SyncFailure::Retryable { retry_after: None });
            }
            self.apply_event_page(ring, codec, page.events, report).await?;
            if let Some(next) = &next {
                self.cache.write().await.set_events_cursor(Some(next.clone()));
            }
            match next {
                Some(next) if has_more => cursor = next,
                _ => return Ok(()),
            }
        }
        Ok(())
    }

    async fn pull_all_events(
        &self,
        api: &ApiClient,
        access_token: &str,
        ring: &Arc<CalendarKeyring>,
        codec: &Arc<dyn CalendarCodec>,
        report: &mut SyncReport,
    ) -> Result<(), SyncFailure> {
        let mut seen = HashSet::new();
        let mut page_cursor: Option<String> = None;
        let mut snapshot: Option<String> = None;
        for _ in 0..MAX_FULL_PAGES {
            let page = api.calendar_list_events_page(access_token, page_cursor.as_deref()).await?;
            if snapshot.is_none() {
                match page.server_time.as_deref().filter(|t| !t.is_empty()) {
                    Some(time) => snapshot = Some(time.to_string()),
                    None => return Err(SyncFailure::Retryable { retry_after: None }),
                }
            }
            let next = page
                .next_cursor
                .clone()
                .filter(|c| page.has_more && !c.is_empty());
            seen.extend(page.events.iter().map(|row| row.id));
            self.apply_event_page(ring, codec, page.events, report).await?;
            match next {
                Some(next) => page_cursor = Some(next),
                None => {
                    let mut cache = self.cache.write().await;
                    report.events.removed += cache.retain_events(&seen);
                    cache.set_events_cursor(snapshot.map(|server_time| SyncCursor {
                        server_time,
                        cursor_id: None,
                    }));
                    return Ok(());
                }
            }
        }
        Err(SyncFailure::Retryable { retry_after: None })
    }

    pub async fn apply_local(
        &self,
        ring: Arc<CalendarKeyring>,
        codec: Arc<dyn CalendarCodec>,
        upserts: Vec<CachedRow>,
        deletes: Vec<(Uuid, i64)>,
        calendars: Vec<CachedCalendar>,
    ) -> Result<(), SyncFailure> {
        let _running = self.run.lock().await;
        let decoded = decode_chunked(&ring, &codec, upserts).await?;
        let mut cache = self.cache.write().await;
        if !calendars.is_empty() {
            cache.apply_calendars(calendars, &[]);
        }
        cache.apply_events(decoded, &deletes);
        drop(cache);
        let mut plan = self.cache.read().await.plan_reindex();
        let jobs = std::mem::take(&mut plan.jobs);
        let outcomes = render_chunked(&ring, &codec, jobs).await?;
        self.cache.write().await.install_reindex(plan, outcomes, now_ms());
        Ok(())
    }

    pub async fn retry_undecryptable(
        &self,
        ring: Arc<CalendarKeyring>,
        codec: Arc<dyn CalendarCodec>,
    ) -> Result<usize, SyncFailure> {
        let _running = self.run.lock().await;
        let rows = self.cache.read().await.undecryptable_rows();
        let decoded = decode_chunked(&ring, &codec, rows).await?;
        let recovered = decoded
            .iter()
            .filter(|row| row.decode != RowDecode::Undecryptable)
            .count();
        let mut cache = self.cache.write().await;
        let recovered = recovered + cache.reopen_calendars(&ring);
        cache.apply_events(decoded, &[]);
        drop(cache);
        let mut plan = self.cache.read().await.plan_reindex();
        let jobs = std::mem::take(&mut plan.jobs);
        let outcomes = render_chunked(&ring, &codec, jobs).await?;
        self.cache.write().await.install_reindex(plan, outcomes, now_ms());
        Ok(recovered)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::calendar::codec::{
        encode_payload, CodecError, DataSelection, ParsedComponent, ParsedResource, PropTextFilter, TimeRange,
    };
    use crate::calendar::crypto::encrypt_blob;
    use crate::crypto::account_key::{AccountKey, AccountKeyring};
    use axum::extract::{Query, State};
    use axum::http::StatusCode as AxumStatus;
    use axum::response::IntoResponse;
    use axum::routing::get;
    use axum::{Json, Router};
    use serde_json::{json, Value};
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct FakeCodec;

    fn ms(value: &str) -> i64 {
        chrono::DateTime::parse_from_rfc3339(value).unwrap().timestamp_millis()
    }

    impl CalendarCodec for FakeCodec {
        fn index(&self, blob: &BlobMap) -> Result<IndexEntry, CodecError> {
            if blob.get("unsupported").is_some() {
                return Err(CodecError::SupportedComponent);
            }
            let text = |key: &str| blob.get(key).and_then(Value::as_str).map(str::to_string);
            let flag = |key: &str| blob.get(key).and_then(Value::as_bool).unwrap_or(false);
            Ok(IndexEntry {
                uid: text("uid"),
                recurrence_id: text("recurrence_id"),
                is_task: flag("is_task"),
                dav_name: text("dav_name"),
                starts_ms: ms(&text("starts_at").unwrap()),
                ends_ms: ms(&text("ends_at").unwrap()),
                recurring: blob.get("recurrence").is_some(),
                trashed: flag("is_trashed"),
            })
        }

        fn render(
            &self,
            members: &[&BlobMap],
            uid_override: Option<&str>,
            stamps: &[RowStamps],
        ) -> Result<Zeroizing<String>, CodecError> {
            if members.iter().any(|m| m.get("render_fails").is_some()) {
                return Err(CodecError::ValidCalendarData);
            }
            let mut out = String::from("BEGIN:VCALENDAR\n");
            for (member, stamp) in members.iter().zip(stamps) {
                let uid = uid_override
                    .map(str::to_string)
                    .or_else(|| member.get("uid").and_then(Value::as_str).map(str::to_string))
                    .unwrap_or_default();
                out.push_str(&format!(
                    "UID:{}\nSUMMARY:{}\nDTSTAMP:{}\n",
                    uid,
                    member.get("title").and_then(Value::as_str).unwrap_or(""),
                    stamp.updated_ms
                ));
            }
            out.push_str("END:VCALENDAR\n");
            Ok(Zeroizing::new(out))
        }

        fn parse(&self, _body: &[u8]) -> Result<ParsedResource, CodecError> {
            Err(CodecError::ValidCalendarData)
        }

        fn merge(&self, _existing: Option<&BlobMap>, _incoming: &ParsedComponent) -> Result<BlobMap, CodecError> {
            Err(CodecError::ValidCalendarData)
        }

        fn overlaps(&self, _members: &[&BlobMap], _range: &TimeRange) -> bool {
            true
        }

        fn select(&self, ics: &str, _selection: &DataSelection) -> Result<Zeroizing<String>, CodecError> {
            Ok(Zeroizing::new(ics.to_string()))
        }

        fn text_match(&self, _members: &[&BlobMap], _filter: &PropTextFilter) -> bool {
            false
        }
    }

    fn ring_with(current: [u8; 32]) -> CalendarKeyring {
        let key: AccountKey = Zeroizing::new(current);
        CalendarKeyring::from_parts(
            &AccountKeyring {
                current: Some(key.clone()),
                all: vec![key],
            },
            &[],
        )
    }

    fn ring() -> CalendarKeyring {
        ring_with([7u8; 32])
    }

    fn cal() -> Uuid {
        Uuid::from_u128(0xc0)
    }

    fn id(n: u128) -> Uuid {
        Uuid::from_u128(n)
    }

    fn at(minute: u32) -> String {
        format!("2026-11-20T10:{:02}:00Z", minute)
    }

    fn payload(extra: Value) -> BlobMap {
        let mut map = json!({
            "title": "t",
            "starts_at": "2026-12-01T09:00:00Z",
            "ends_at": "2026-12-01T10:00:00Z"
        })
        .as_object()
        .unwrap()
        .clone();
        if let Value::Object(extra) = extra {
            map.extend(extra);
        }
        map
    }

    fn sealed(ring: &CalendarKeyring, event: Uuid, version: i64, created: &str, extra: Value) -> EventRow {
        let plaintext = encode_payload(&payload(extra));
        let blob = encrypt_blob(ring, &plaintext, &Binding::event(cal(), event), None).unwrap();
        EventRow {
            id: event,
            calendar_id: cal(),
            encrypted_blob: Some(blob.encrypted_blob),
            blob_nonce: Some(blob.blob_nonce),
            created_at: Some(created.to_string()),
            updated_at: created.to_string(),
            version,
            deleted: false,
        }
    }

    fn tombstone(event: Uuid, version: i64) -> EventRow {
        EventRow {
            id: event,
            calendar_id: cal(),
            encrypted_blob: None,
            blob_nonce: None,
            created_at: None,
            updated_at: at(59),
            version,
            deleted: true,
        }
    }

    fn calendar_row(ring: &CalendarKeyring, calendar: Uuid, version: i64) -> CalendarRow {
        let plaintext = encode_payload(json!({"name": "Work", "color": "#00f"}).as_object().unwrap());
        let blob = encrypt_blob(ring, &plaintext, &Binding::calendar(calendar), None).unwrap();
        CalendarRow {
            id: calendar,
            encrypted_blob: Some(blob.encrypted_blob),
            blob_nonce: Some(blob.blob_nonce),
            is_visible: Some(true),
            is_default: Some(true),
            created_at: Some(at(0)),
            updated_at: at(0),
            version,
            deleted: false,
        }
    }

    fn indexed(event: Uuid, created: &str, entry: IndexEntry, revision: i64) -> CachedRow {
        CachedRow {
            id: event,
            calendar_id: cal(),
            version: 1,
            updated_at: created.to_string(),
            created_at: Some(created.to_string()),
            encrypted_blob: String::new(),
            blob_nonce: String::new(),
            decode: RowDecode::Indexed { entry, revision },
        }
    }

    fn entry(uid: Option<&str>) -> IndexEntry {
        IndexEntry {
            uid: uid.map(str::to_string),
            recurrence_id: None,
            is_task: false,
            dav_name: None,
            starts_ms: 1_000,
            ends_ms: 2_000,
            recurring: false,
            trashed: false,
        }
    }

    fn loaded(rows: Vec<EventRow>) -> CalendarCache {
        let ring = ring();
        let mut cache = CalendarCache::new();
        cache.apply_calendars(vec![CachedCalendar::from_row(&ring, calendar_row(&ring, cal(), 1)).unwrap()], &[]);
        apply(&mut cache, &ring, rows);
        cache
    }

    fn apply(cache: &mut CalendarCache, ring: &CalendarKeyring, rows: Vec<EventRow>) -> ApplyStats {
        let (mut upserts, deletes, skipped) = cache.split_event_rows(rows);
        decode_event_rows(ring, &FakeCodec, &mut upserts);
        let mut stats = cache.apply_events(upserts, &deletes);
        stats.skipped += skipped;
        cache.reindex(ring, &FakeCodec, now_ms());
        stats
    }

    fn hrefs(cache: &CalendarCache) -> Vec<String> {
        cache.index(&cal()).unwrap().groups.keys().cloned().collect()
    }

    #[test]
    fn object_names_follow_grammar() {
        assert!(valid_object_name("a.ics"));
        assert!(valid_object_name("A-z_0.9@x+y~.ics"));
        assert!(!valid_object_name(".hidden.ics"));
        assert!(!valid_object_name(".ics"));
        assert!(!valid_object_name("a.ICS"));
        assert!(!valid_object_name("a b.ics"));
        assert!(!valid_object_name("a/b.ics"));
        assert!(!valid_object_name("..%2f.ics"));
        assert!(!valid_object_name("caf\u{e9}.ics"));
        assert!(!valid_object_name("a.ics\0"));
        assert!(!valid_object_name("a\0.ics"));
        assert!(valid_object_name(&format!("{}.ics", "a".repeat(255))));
        assert!(!valid_object_name(&format!("{}.ics", "a".repeat(256))));
    }

    #[test]
    fn derived_names_hash_unsafe_uids() {
        assert_eq!(derived_name("abc@host"), "abc@host.ics");
        assert_eq!(derived_name(&"u".repeat(200)), format!("{}.ics", "u".repeat(200)));
        let long = "u".repeat(201);
        for unsafe_uid in ["", ".x", "a/b", "a b", "a\nb", "\u{e9}", "a%2fb", long.as_str()] {
            let name = derived_name(unsafe_uid);
            assert!(name.starts_with("h-") && name.len() == 2 + 32 + 4, "{}", name);
            assert!(valid_object_name(&name));
        }
        assert_ne!(derived_name("a/b"), derived_name("a/c"));
        assert_eq!(derived_name("a/b"), derived_name("a/b"));
    }

    #[test]
    fn etags_and_ctags_are_stable() {
        let etag = etag_for("BEGIN:VCALENDAR");
        assert_eq!(etag.len(), 34);
        assert!(etag.starts_with('"') && etag.ends_with('"'));
        assert_eq!(etag, etag_for("BEGIN:VCALENDAR"));
        assert_ne!(etag, etag_for("BEGIN:VCALENDAR "));
        let one = ctag_for([("a.ics", "\"1\""), ("b.ics", "\"2\"")]);
        let two = ctag_for([("b.ics", "\"2\""), ("a.ics", "\"1\"")]);
        assert_eq!(one, two);
        assert_ne!(one, ctag_for([("a.ics", "\"1\"")]));
        assert_ne!(ctag_for([("ab", "c")]), ctag_for([("a", "bc")]));
        assert_ne!(ctag_for(std::iter::empty()), one);
    }

    #[test]
    fn sync_tokens_parse_strictly() {
        let epoch = "0123456789abcdef0123456789abcdef";
        let token = format_sync_token(epoch, 42);
        assert_eq!(parse_sync_token(&token), Some((epoch, 42)));
        let bad = [
            String::new(),
            "42".to_string(),
            format!("http://aster.invalid/ns/sync/{}-1", epoch),
            format!("{}{}-1", SYNC_TOKEN_PREFIX, epoch.to_uppercase()),
            format!("{}{}-1", SYNC_TOKEN_PREFIX, &epoch[1..]),
            format!("{}{}-", SYNC_TOKEN_PREFIX, epoch),
            format!("{}{}--1", SYNC_TOKEN_PREFIX, epoch),
            format!("{}{}-1a", SYNC_TOKEN_PREFIX, epoch),
            format!("{}{}-99999999999999999999", SYNC_TOKEN_PREFIX, epoch),
            format!("{}{}-1 ", SYNC_TOKEN_PREFIX, epoch),
            format!("{}{}-+1", SYNC_TOKEN_PREFIX, epoch),
        ];
        for token in bad {
            assert_eq!(parse_sync_token(&token), None, "{}", token);
        }
    }

    #[test]
    fn empty_uids_get_stable_synthetic_uids() {
        let rows = vec![indexed(id(1), &at(1), entry(None), 0), indexed(id(2), &at(2), entry(Some("")), 0)];
        let layout = layout_calendar(&rows);
        let uids: Vec<_> = layout.groups.iter().map(|g| g.uid.clone()).collect();
        assert_eq!(uids, vec![format!("{}@aster.calendar", id(1)), format!("{}@aster.calendar", id(2))]);
        assert!(layout.groups.iter().all(|g| g.uid_override.as_deref() == Some(g.uid.as_str())));
        assert_eq!(layout.groups[0].href, format!("{}@aster.calendar.ics", id(1)));
    }

    #[test]
    fn duplicate_masters_keep_the_oldest() {
        let rows = vec![
            indexed(id(3), &at(5), entry(Some("same")), 0),
            indexed(id(2), &at(1), entry(Some("same")), 0),
            indexed(id(1), &at(1), entry(Some("same")), 0),
        ];
        let layout = layout_calendar(&rows);
        assert_eq!(layout.groups.len(), 3);
        let canonical = layout.groups.iter().find(|g| g.uid == "same").unwrap();
        assert_eq!(canonical.master, Some(id(1)));
        assert_eq!(canonical.uid_override, None);
        assert_eq!(canonical.href, "same.ics");
        for dup in [id(2), id(3)] {
            let group = layout.groups.iter().find(|g| g.master == Some(dup)).unwrap();
            assert_eq!(group.uid, format!("{}@dup.aster.calendar", dup));
            assert_eq!(group.uid_override.as_deref(), Some(group.uid.as_str()));
            assert_eq!(group.members, vec![dup]);
        }
    }

    #[test]
    fn duplicate_overrides_keep_the_newest_revision() {
        let mut master = entry(Some("r"));
        master.recurring = true;
        let mut first = entry(Some("r"));
        first.recurrence_id = Some("20261201T090000Z".into());
        let rows = vec![
            indexed(id(1), &at(1), master, 0),
            indexed(id(2), &at(2), first.clone(), 10),
            indexed(id(3), &at(3), first.clone(), 30),
            indexed(id(4), &at(4), first, 20),
        ];
        let layout = layout_calendar(&rows);
        assert_eq!(layout.groups.len(), 1);
        let group = &layout.groups[0];
        assert_eq!(group.members, vec![id(1), id(3)]);
        assert!(group.recurring);
        assert_eq!(group.last_end, None);
    }

    #[test]
    fn override_only_groups_name_from_the_oldest_override() {
        let mut late = entry(Some("orphan"));
        late.recurrence_id = Some("B".into());
        late.dav_name = Some("late.ics".into());
        let mut early = entry(Some("orphan"));
        early.recurrence_id = Some("A".into());
        early.dav_name = Some("early.ics".into());
        let rows = vec![indexed(id(9), &at(9), late, 0), indexed(id(8), &at(1), early, 0)];
        let layout = layout_calendar(&rows);
        assert_eq!(layout.groups.len(), 1);
        assert_eq!(layout.groups[0].href, "early.ics");
        assert_eq!(layout.groups[0].master, None);
        assert_eq!(layout.groups[0].members, vec![id(8), id(9)]);
        assert_eq!(layout.groups[0].last_end, Some(2_000));
    }

    #[test]
    fn tasks_are_hidden_but_reserve_uids() {
        let mut task = entry(Some("todo-1"));
        task.is_task = true;
        let mut trashed = entry(Some("gone"));
        trashed.trashed = true;
        let rows = vec![
            indexed(id(1), &at(1), task, 0),
            indexed(id(2), &at(2), trashed, 0),
            indexed(id(3), &at(3), entry(Some("kept")), 0),
        ];
        let layout = layout_calendar(&rows);
        assert_eq!(layout.groups.len(), 1);
        assert_eq!(layout.groups[0].uid, "kept");
        assert!(layout.task_uids.contains("todo-1"));
        assert!(!layout.task_uids.contains("gone"));
    }

    #[test]
    fn stored_names_are_used_only_when_valid() {
        let mut good = entry(Some("a/b"));
        good.dav_name = Some("client-name.ics".into());
        let mut bad = entry(Some("c"));
        bad.dav_name = Some("../etc.ics".into());
        let rows = vec![indexed(id(1), &at(1), good, 0), indexed(id(2), &at(2), bad, 0)];
        let names: Vec<_> = layout_calendar(&rows).groups.into_iter().map(|g| g.href).collect();
        assert_eq!(names, vec!["client-name.ics".to_string(), "c.ics".to_string()]);
    }

    #[test]
    fn colliding_names_go_to_the_later_group() {
        let mut first = entry(Some("one"));
        first.dav_name = Some("x.ics".into());
        let mut second = entry(Some("two"));
        second.dav_name = Some("x.ics".into());
        let third = entry(Some("x"));
        let rows = vec![
            indexed(id(2), &at(2), second, 0),
            indexed(id(1), &at(1), first, 0),
            indexed(id(3), &at(3), third, 0),
        ];
        let layout = layout_calendar(&rows);
        let by_uid: HashMap<_, _> = layout.groups.iter().map(|g| (g.uid.as_str(), g.href.as_str())).collect();
        assert_eq!(by_uid["one"], "x.ics");
        assert_eq!(by_uid["two"], hashed_name(&id(2).to_string()));
        assert_eq!(by_uid["x"], hashed_name(&id(3).to_string()));
        let unique: HashSet<_> = by_uid.values().collect();
        assert_eq!(unique.len(), 3);
    }

    #[test]
    fn pending_and_failed_rows_are_not_listed() {
        let mut rows = vec![indexed(id(1), &at(1), entry(Some("ok")), 0)];
        for (n, decode) in [(2, RowDecode::Pending), (3, RowDecode::Unsupported), (4, RowDecode::Undecryptable)] {
            let mut row = indexed(id(n), &at(1), entry(Some("x")), 0);
            row.decode = decode;
            rows.push(row);
        }
        assert_eq!(layout_calendar(&rows).groups.len(), 1);
    }

    #[test]
    fn cache_indexes_encrypted_rows() {
        let ring = ring();
        let cache = loaded(vec![
            sealed(&ring, id(1), 1, &at(1), json!({"uid": "meet@x"})),
            sealed(&ring, id(2), 1, &at(2), json!({"uid": "a/b"})),
        ]);
        assert_eq!(hrefs(&cache), vec![derived_name("a/b"), "meet@x.ics".to_string()]);
        let group = cache.group(&cal(), "meet@x.ics").unwrap();
        assert_eq!(group.etag.len(), 34);
        assert_eq!(cache.index(&cal()).unwrap().href_for_uid("a/b"), Some(derived_name("a/b").as_str()));
        assert_eq!(cache.calendar(&cal()).unwrap().name.as_deref().map(|n| n.as_str()), Some("Work"));
        assert_eq!(cache.undecryptable_count(), 0);
        assert_eq!(cache.dirty_calendars(), 0);
        assert!(cache.ctag(&cal()).is_some());
        assert!(!cache.uid_reserved(&cal(), "meet@x"));
    }

    #[test]
    fn unrendered_objects_keep_their_uid_reserved() {
        let ring = ring();
        let mut cache = loaded(vec![
            sealed(&ring, id(1), 1, &at(1), json!({"uid": "ok"})),
            sealed(&ring, id(2), 1, &at(2), json!({"uid": "broken", "render_fails": true})),
        ]);
        assert_eq!(hrefs(&cache), vec!["ok.ics".to_string()]);
        assert!(cache.uid_reserved(&cal(), "broken"));
        assert!(!cache.uid_reserved(&cal(), "ok"));
        apply(&mut cache, &ring, vec![sealed(&ring, id(2), 2, &at(2), json!({"uid": "broken"}))]);
        assert_eq!(hrefs(&cache), vec!["broken.ics".to_string(), "ok.ics".to_string()]);
        assert!(!cache.uid_reserved(&cal(), "broken"));
    }

    #[test]
    fn older_versions_and_tombstones_are_handled() {
        let ring = ring();
        let mut cache = loaded(vec![sealed(&ring, id(1), 5, &at(1), json!({"uid": "u", "title": "new"}))]);
        let etag = cache.group(&cal(), "u.ics").unwrap().etag.clone();
        let ctag = cache.ctag(&cal()).unwrap();
        let stats = apply(&mut cache, &ring, vec![sealed(&ring, id(1), 4, &at(1), json!({"uid": "u", "title": "old"}))]);
        assert_eq!(stats.skipped, 1);
        assert_eq!(cache.group(&cal(), "u.ics").unwrap().etag, etag);
        let stats = apply(&mut cache, &ring, vec![tombstone(id(1), 3)]);
        assert_eq!((stats.removed, stats.skipped), (0, 1));
        assert!(cache.row(&id(1)).is_some());
        let stats = apply(&mut cache, &ring, vec![sealed(&ring, id(1), 6, &at(1), json!({"uid": "u", "title": "newer"}))]);
        assert_eq!(stats.upserted, 1);
        assert_ne!(cache.group(&cal(), "u.ics").unwrap().etag, etag);
        assert_ne!(cache.ctag(&cal()).unwrap(), ctag);
        let stats = apply(&mut cache, &ring, vec![tombstone(id(1), 7)]);
        assert_eq!(stats.removed, 1);
        assert!(hrefs(&cache).is_empty());
        let stats = apply(&mut cache, &ring, vec![tombstone(id(99), 1)]);
        assert_eq!(stats.removed, 0);
    }

    #[test]
    fn foreign_and_malformed_rows_are_counted_not_listed() {
        let ring = ring();
        let foreign = ring_with([9u8; 32]);
        let mut tampered = sealed(&ring, id(3), 1, &at(3), json!({"uid": "t"}));
        tampered.blob_nonce = Some("AAAAAAAAAAAAAAAA".into());
        let mut garbage = sealed(&ring, id(4), 1, &at(4), json!({"uid": "g"}));
        garbage.encrypted_blob = Some("AQID".into());
        let mut no_nonce = sealed(&ring, id(6), 1, &at(6), json!({"uid": "n"}));
        no_nonce.blob_nonce = None;
        let cache = loaded(vec![
            sealed(&foreign, id(1), 1, &at(1), json!({"uid": "f"})),
            sealed(&ring, id(2), 1, &at(2), json!({"uid": "ok"})),
            tampered,
            garbage,
            sealed(&ring, id(5), 1, &at(5), json!({"uid": "u", "unsupported": true})),
            no_nonce,
        ]);
        assert_eq!(hrefs(&cache), vec!["ok.ics".to_string()]);
        assert_eq!(cache.undecryptable_count(), 3);
        assert_eq!(cache.row(&id(5)).unwrap().decode, RowDecode::Unsupported);
        assert!(cache.row(&id(6)).is_none());
    }

    #[test]
    fn rows_bound_to_another_event_do_not_open() {
        let ring = ring();
        let mut moved = sealed(&ring, id(1), 1, &at(1), json!({"uid": "m"}));
        moved.id = id(2);
        let mut rehomed = sealed(&ring, id(3), 1, &at(1), json!({"uid": "r"}));
        rehomed.calendar_id = id(0xc1);
        let mut cache = loaded(vec![moved]);
        apply(&mut cache, &ring, vec![rehomed]);
        assert!(hrefs(&cache).is_empty());
        assert_eq!(cache.undecryptable_count(), 2);
    }

    #[test]
    fn a_post_quantum_row_is_remembered_even_when_unreadable() {
        use base64::Engine as _;
        let ring = ring();
        let classical = loaded(vec![sealed(&ring, id(1), 1, &at(1), json!({"uid": "a"}))]);
        assert!(!classical.pq_seen());
        let mut framed = vec![FORMAT_V3];
        framed.extend_from_slice(&[1u8; 16]);
        framed.extend_from_slice(&[2u8; 40]);
        let mut row = sealed(&ring, id(2), 1, &at(2), json!({"uid": "b"}));
        row.encrypted_blob = Some(base64::engine::general_purpose::STANDARD.encode(&framed));
        let mut cache = loaded(vec![row]);
        assert!(cache.pq_seen());
        assert_eq!(cache.undecryptable_count(), 1);
        cache.rebuild();
        assert!(cache.pq_seen());
        cache.wipe();
        assert!(!cache.pq_seen());
    }

    #[test]
    fn payloads_without_times_are_unsupported() {
        let ring = ring();
        let plaintext = encode_payload(json!({"uid": "x"}).as_object().unwrap());
        let blob = encrypt_blob(&ring, &plaintext, &Binding::event(cal(), id(1)), None).unwrap();
        let mut row = sealed(&ring, id(1), 1, &at(1), json!({}));
        row.encrypted_blob = Some(blob.encrypted_blob);
        row.blob_nonce = Some(blob.blob_nonce);
        let cache = loaded(vec![row]);
        assert_eq!(cache.row(&id(1)).unwrap().decode, RowDecode::Unsupported);
        assert_eq!(cache.undecryptable_count(), 0);
    }

    #[test]
    fn failed_renders_are_left_out() {
        let ring = ring();
        let cache = loaded(vec![
            sealed(&ring, id(1), 1, &at(1), json!({"uid": "bad", "render_fails": true})),
            sealed(&ring, id(2), 1, &at(2), json!({"uid": "good"})),
        ]);
        assert_eq!(hrefs(&cache), vec!["good.ics".to_string()]);
    }

    #[test]
    fn an_edit_that_cannot_render_keeps_the_last_good_copy() {
        let ring = ring();
        let mut cache = loaded(vec![sealed(&ring, id(1), 1, &at(1), json!({"uid": "a"}))]);
        let etag = cache.group(&cal(), "a.ics").unwrap().etag.clone();
        let token = cache.sync_token(&cal()).unwrap();
        apply(&mut cache, &ring, vec![sealed(&ring, id(1), 2, &at(1), json!({"uid": "a", "render_fails": true}))]);
        assert_eq!(hrefs(&cache), vec!["a.ics".to_string()]);
        assert_eq!(cache.group(&cal(), "a.ics").unwrap().etag, etag);
        let changes = cache.changes_since(&cal(), Some(&token)).unwrap();
        assert!(changes.removed.is_empty());
        apply(&mut cache, &ring, vec![sealed(&ring, id(1), 3, &at(1), json!({"uid": "a", "title": "fixed"}))]);
        assert_ne!(cache.group(&cal(), "a.ics").unwrap().etag, etag);
        apply(&mut cache, &ring, vec![tombstone(id(1), 4)]);
        assert!(hrefs(&cache).is_empty());
        let changes = cache.changes_since(&cal(), Some(&token)).unwrap();
        assert_eq!(changes.removed, vec!["a.ics".to_string()]);
    }

    #[test]
    fn a_row_that_stops_decrypting_is_not_reported_as_deleted() {
        let ring = ring();
        let mut cache = loaded(vec![
            sealed(&ring, id(1), 1, &at(1), json!({"uid": "a"})),
            sealed(&ring, id(2), 1, &at(2), json!({"uid": "b"})),
        ]);
        let token = cache.sync_token(&cal()).unwrap();
        let mut tampered = sealed(&ring, id(1), 2, &at(1), json!({"uid": "a"}));
        tampered.blob_nonce = Some("AAAAAAAAAAAAAAAA".into());
        apply(&mut cache, &ring, vec![tampered]);
        assert!(cache.row(&id(1)).unwrap().entry().is_none());
        assert_eq!(hrefs(&cache), vec!["a.ics".to_string(), "b.ics".to_string()]);
        let changes = cache.changes_since(&cal(), Some(&token)).unwrap();
        assert!(changes.removed.is_empty());
        apply(&mut cache, &ring, vec![tombstone(id(1), 3)]);
        assert_eq!(hrefs(&cache), vec!["b.ics".to_string()]);
    }

    #[test]
    fn sync_log_reports_changes_and_removals() {
        let ring = ring();
        let mut cache = loaded(vec![sealed(&ring, id(1), 1, &at(1), json!({"uid": "a"}))]);
        let first = cache.sync_token(&cal()).unwrap();
        let initial = cache.changes_since(&cal(), None).unwrap();
        assert_eq!(initial.token, first);
        assert_eq!(initial.changed.len(), 1);
        assert_eq!(cache.changes_since(&cal(), Some("")).unwrap(), initial);
        apply(&mut cache, &ring, vec![sealed(&ring, id(2), 1, &at(2), json!({"uid": "b"}))]);
        apply(&mut cache, &ring, vec![tombstone(id(1), 2)]);
        let changes = cache.changes_since(&cal(), Some(&first)).unwrap();
        assert_eq!(changes.changed.iter().map(|c| c.0.as_str()).collect::<Vec<_>>(), vec!["b.ics"]);
        assert_eq!(changes.removed, vec!["a.ics".to_string()]);
        let latest = cache.changes_since(&cal(), Some(&changes.token)).unwrap();
        assert!(latest.changed.is_empty() && latest.removed.is_empty());
        assert_eq!(latest.token, changes.token);
        let unchanged = cache.sync_token(&cal()).unwrap();
        apply(&mut cache, &ring, vec![sealed(&ring, id(2), 1, &at(2), json!({"uid": "b"}))]);
        assert_eq!(cache.sync_token(&cal()).unwrap(), unchanged);
    }

    #[test]
    fn foreign_tokens_are_refused() {
        let ring = ring();
        let mut cache = loaded(vec![sealed(&ring, id(1), 1, &at(1), json!({"uid": "a"}))]);
        let token = cache.sync_token(&cal()).unwrap();
        let (epoch, seq) = parse_sync_token(&token).unwrap();
        let epoch = epoch.to_string();
        assert_eq!(cache.changes_since(&cal(), Some(&format_sync_token(&epoch, seq + 1))), Err(TokenError::Invalid));
        assert_eq!(
            cache.changes_since(&cal(), Some(&format_sync_token(&"0".repeat(32), seq))),
            Err(TokenError::Invalid)
        );
        assert_eq!(cache.changes_since(&cal(), Some("garbage")), Err(TokenError::Invalid));
        assert_ne!(cache.calendar_epoch(&cal()), cache.calendar_epoch(&id(9)));
        assert_ne!(cache.calendar_epoch(&cal()), cache.epoch());
        let elsewhere = format_sync_token(&cache.calendar_epoch(&id(9)), seq);
        assert_eq!(cache.changes_since(&cal(), Some(&elsewhere)), Err(TokenError::Invalid));
        assert_eq!(cache.change_log(&cal(), &elsewhere), Err(TokenError::Invalid));
        assert!(cache.changes_since(&cal(), Some(&token)).is_ok());
        assert_eq!(cache.changes_since(&id(5), None), Err(TokenError::Invalid));
        cache.wipe();
        assert_ne!(cache.epoch(), epoch);
        assert_eq!(cache.row_count(), 0);
        assert!(cache.calendar_ids().is_empty());
        assert!(cache.events_cursor().is_none());
        assert_eq!(cache.render_cache_len(), 0);
    }

    #[test]
    fn sync_log_trims_by_count_and_age() {
        let mut index = CalendarIndex::default();
        for n in 0..(SYNC_LOG_ENTRIES + 5) {
            index.record(&format!("{}.ics", n), Some("e"), 1_000);
        }
        index.trim(1_000);
        assert_eq!(index.log.len(), SYNC_LOG_ENTRIES);
        assert_eq!(index.floor, 5);
        index.record("late.ics", None, 1_000 + SYNC_LOG_MAX_AGE_MS + 10);
        index.trim(1_000 + SYNC_LOG_MAX_AGE_MS + 10);
        assert_eq!(index.log.len(), 1);
        assert_eq!(index.floor, index.seq - 1);
    }

    fn calendar_at(ring: &CalendarKeyring, calendar: Uuid, version: i64, name: &str, rev_at: i64) -> CachedCalendar {
        let plaintext = encode_payload(json!({"name": name, "color": "#00f", "rev_at": rev_at}).as_object().unwrap());
        let blob = encrypt_blob(ring, &plaintext, &Binding::calendar(calendar), None).unwrap();
        let row = CalendarRow {
            encrypted_blob: Some(blob.encrypted_blob),
            blob_nonce: Some(blob.blob_nonce),
            ..calendar_row(ring, calendar, version)
        };
        CachedCalendar::from_row(ring, row).unwrap()
    }

    fn calendar_name(cache: &CalendarCache) -> String {
        cache.calendar(&cal()).unwrap().name.as_deref().unwrap().to_string()
    }

    #[test]
    fn an_older_calendar_revision_never_replaces_a_newer_one() {
        let ring = ring();
        let mut cache = CalendarCache::new();
        cache.apply_calendars(vec![calendar_at(&ring, cal(), 2, "Current", 2_000)], &[]);
        assert_eq!(cache.calendar(&cal()).unwrap().revision, 2_000);
        let stats = cache.apply_calendars(vec![calendar_at(&ring, cal(), 3, "Stale", 1_000)], &[]);
        assert_eq!((stats.upserted, stats.skipped), (0, 1));
        assert_eq!(calendar_name(&cache), "Current");
        cache.apply_calendars(vec![calendar_at(&ring, cal(), 4, "Same", 2_000)], &[]);
        assert_eq!(calendar_name(&cache), "Same");
        cache.apply_calendars(vec![], &[(cal(), 5)]);
        assert!(cache.calendar(&cal()).is_none());
        cache.rebuild();
        let stats = cache.apply_calendars(vec![calendar_at(&ring, cal(), 6, "Stale", 1_000)], &[]);
        assert_eq!(stats.skipped, 1);
        assert!(cache.calendar(&cal()).is_none());
        cache.apply_calendars(vec![calendar_at(&ring, cal(), 7, "Next", 2_500)], &[]);
        assert_eq!(calendar_name(&cache), "Next");
        cache.wipe();
        cache.apply_calendars(vec![calendar_at(&ring, cal(), 1, "Fresh", 10)], &[]);
        assert_eq!(calendar_name(&cache), "Fresh");
    }

    #[test]
    fn an_older_event_revision_is_refused_after_a_delete_and_a_rebuild() {
        let ring = ring();
        let mut cache = loaded(vec![sealed(&ring, id(1), 2, &at(1), json!({"uid": "a", "rev_at": 5_000}))]);
        let stats = apply(&mut cache, &ring, vec![sealed(&ring, id(1), 3, &at(1), json!({"uid": "a", "rev_at": 4_000}))]);
        assert_eq!((stats.upserted, stats.skipped), (0, 1));
        assert_eq!(cache.row(&id(1)).unwrap().version, 2);
        apply(&mut cache, &ring, vec![tombstone(id(1), 4)]);
        assert!(cache.row(&id(1)).is_none());
        let stats = apply(&mut cache, &ring, vec![sealed(&ring, id(1), 5, &at(1), json!({"uid": "a", "rev_at": 4_000}))]);
        assert_eq!(stats.skipped, 1);
        assert!(cache.row(&id(1)).is_none());
        cache.rebuild();
        cache.apply_calendars(vec![CachedCalendar::from_row(&ring, calendar_row(&ring, cal(), 1)).unwrap()], &[]);
        apply(&mut cache, &ring, vec![sealed(&ring, id(1), 6, &at(1), json!({"uid": "a", "rev_at": 4_000}))]);
        assert!(cache.row(&id(1)).is_none());
        apply(&mut cache, &ring, vec![sealed(&ring, id(1), 7, &at(1), json!({"uid": "a", "rev_at": 5_000}))]);
        assert_eq!(cache.row(&id(1)).unwrap().version, 7);
    }

    fn change_hrefs(changes: &[(String, String)]) -> Vec<String> {
        let mut out: Vec<String> = changes.iter().map(|(href, _)| href.clone()).collect();
        out.sort();
        out
    }

    #[test]
    fn a_limited_first_page_continues_from_its_token() {
        let ring = ring();
        let rows = (1..=5u128)
            .map(|n| sealed(&ring, id(n), 1, &at(n as u32), json!({"uid": format!("page-{n}")})))
            .collect();
        let cache = loaded(rows);
        let all = cache.changes_since(&cal(), None).unwrap();
        assert_eq!(all.changed.len(), 5);

        let mut collected = Vec::new();
        let mut page = cache.first_page(&cal(), 2).unwrap().unwrap();
        assert_eq!(page.changed.len(), 2);
        let mut rounds = 0;
        loop {
            collected.extend(page.changed.iter().cloned());
            let next = cache.changes_since(&cal(), Some(&page.token)).unwrap();
            if next.changed.is_empty() {
                assert!(next.removed.is_empty());
                break;
            }
            assert!(next.changed.iter().all(|(href, _)| !collected.iter().any(|(seen, _)| seen == href)));
            page = next;
            rounds += 1;
            assert!(rounds < 5);
        }
        assert_eq!(change_hrefs(&collected), change_hrefs(&all.changed));

        let whole = cache.first_page(&cal(), 5).unwrap().unwrap();
        assert_eq!(change_hrefs(&whole.changed), change_hrefs(&all.changed));
        assert!(cache.changes_since(&cal(), Some(&whole.token)).unwrap().changed.is_empty());
        assert_eq!(cache.first_page(&id(77), 2), Err(TokenError::Invalid));
    }

    #[test]
    fn a_first_page_never_splits_members_older_than_the_log() {
        let ring = ring();
        let rows = (1..=5u128)
            .map(|n| sealed(&ring, id(n), 1, &at(n as u32), json!({"uid": format!("old-{n}")})))
            .collect();
        let mut cache = loaded(rows);
        let all = change_hrefs(&cache.changes_since(&cal(), None).unwrap().changed);
        let later = now_ms() + SYNC_LOG_MAX_AGE_MS + 60_000;
        let index = cache.index.get_mut(&cal()).unwrap();
        index.trim(later);
        assert!(index.log.is_empty());
        assert_eq!(cache.first_page(&cal(), 4), Ok(None));
        assert_eq!(cache.first_page(&cal(), 1), Ok(None));
        let page = cache.first_page(&cal(), 5).unwrap().unwrap();
        assert_eq!(change_hrefs(&page.changed), all);
        assert!(cache.changes_since(&cal(), Some(&page.token)).unwrap().changed.is_empty());

        let index = cache.index.get_mut(&cal()).unwrap();
        index.record(&all[2], Some("fresh"), later);
        let page = cache.first_page(&cal(), 4).unwrap().unwrap();
        assert_eq!(page.changed.len(), 4);
        assert!(!page.changed.iter().any(|(href, _)| *href == all[2]));
        let rest = cache.changes_since(&cal(), Some(&page.token)).unwrap();
        assert_eq!(change_hrefs(&rest.changed), vec![all[2].clone()]);
        assert_eq!(cache.first_page(&cal(), 3), Ok(None));
    }

    #[test]
    fn trimmed_tokens_are_refused() {
        let ring = ring();
        let mut cache = loaded(vec![sealed(&ring, id(1), 1, &at(1), json!({"uid": "a"}))]);
        let old = cache.sync_token(&cal()).unwrap();
        let index = cache.index.get_mut(&cal()).unwrap();
        for n in 0..(SYNC_LOG_ENTRIES + 1) {
            index.record(&format!("{}.ics", n), None, now_ms());
        }
        index.trim(now_ms());
        assert_eq!(cache.changes_since(&cal(), Some(&old)), Err(TokenError::Invalid));
    }

    #[test]
    fn render_cache_is_bounded() {
        let mut lru = RenderLru::default();
        for n in 0..(RENDER_LRU_ENTRIES + 10) {
            lru.put((cal(), format!("{}.ics", n), "e".into()), Zeroizing::new("x".into()));
        }
        assert_eq!(lru.len(), RENDER_LRU_ENTRIES);
        assert!(lru.get(&(cal(), "0.ics".into(), "e".into())).is_none());
        assert!(lru.get(&(cal(), "10.ics".into(), "e".into())).is_some());
        lru.put((cal(), "big".into(), "e".into()), Zeroizing::new("y".repeat(RENDER_LRU_BYTES + 1)));
        assert!(lru.get(&(cal(), "big".into(), "e".into())).is_none());
        let half = RENDER_LRU_BYTES / 2 + 1;
        lru.put((cal(), "h1".into(), "e".into()), Zeroizing::new("y".repeat(half)));
        lru.put((cal(), "h2".into(), "e".into()), Zeroizing::new("y".repeat(half)));
        assert!(lru.bytes <= RENDER_LRU_BYTES);
        assert!(lru.get(&(cal(), "h1".into(), "e".into())).is_none());
        assert!(lru.get(&(cal(), "h2".into(), "e".into())).is_some());
        lru.put((cal(), "h2".into(), "e".into()), Zeroizing::new("z".into()));
        assert_eq!(lru.bytes, lru.entries.values().map(|v| v.1.len()).sum::<usize>());
        assert_eq!(lru.order.len(), lru.entries.len());
    }

    #[test]
    fn recently_used_renders_survive() {
        let mut lru = RenderLru::default();
        let key = |n: usize| (cal(), format!("{}.ics", n), "e".to_string());
        for n in 0..RENDER_LRU_ENTRIES {
            lru.put(key(n), Zeroizing::new("x".into()));
        }
        assert!(lru.get(&key(0)).is_some());
        lru.put(key(RENDER_LRU_ENTRIES), Zeroizing::new("x".into()));
        assert!(lru.get(&key(0)).is_some());
        assert!(lru.get(&key(1)).is_none());
    }

    #[test]
    fn reindex_seeds_the_render_cache() {
        let ring = ring();
        let mut cache = loaded(vec![sealed(&ring, id(1), 1, &at(1), json!({"uid": "a", "title": "x"}))]);
        let etag = cache.group(&cal(), "a.ics").unwrap().etag.clone();
        let ics = cache.cached_render(cal(), "a.ics", &etag).unwrap();
        assert_eq!(etag_for(&ics), etag);
        assert!(cache.cached_render(cal(), "a.ics", "\"other\"").is_none());
        apply(&mut cache, &ring, vec![tombstone(id(1), 2)]);
        assert!(cache.cached_render(cal(), "a.ics", &etag).is_none());
    }

    #[test]
    fn stale_plans_are_not_installed() {
        let ring = ring();
        let mut cache = loaded(vec![]);
        let (mut rows, _, _) = cache.split_event_rows(vec![sealed(&ring, id(1), 1, &at(1), json!({"uid": "a"}))]);
        decode_event_rows(&ring, &FakeCodec, &mut rows);
        cache.apply_events(rows, &[]);
        let mut plan = cache.plan_reindex();
        let jobs = std::mem::take(&mut plan.jobs);
        let outcomes: Vec<_> = jobs.iter().map(|job| render_job(&ring, &FakeCodec, job)).collect();
        let (mut newer, _, _) = cache.split_event_rows(vec![sealed(&ring, id(1), 2, &at(1), json!({"uid": "a"}))]);
        decode_event_rows(&ring, &FakeCodec, &mut newer);
        cache.apply_events(newer, &[]);
        cache.install_reindex(plan, outcomes, now_ms());
        assert!(hrefs(&cache).is_empty());
        assert_eq!(cache.dirty_calendars(), 1);
        cache.reindex(&ring, &FakeCodec, now_ms());
        assert_eq!(hrefs(&cache), vec!["a.ics".to_string()]);
    }

    #[test]
    fn pending_rows_are_never_stored() {
        let ring = ring();
        let mut cache = loaded(vec![]);
        let (rows, _, _) = cache.split_event_rows(vec![sealed(&ring, id(1), 1, &at(1), json!({"uid": "a"}))]);
        let stats = cache.apply_events(rows, &[]);
        assert_eq!((stats.upserted, stats.skipped), (0, 1));
        assert_eq!(cache.row_count(), 0);
    }

    #[test]
    fn deleting_a_calendar_drops_its_rows() {
        let ring = ring();
        let mut cache = loaded(vec![sealed(&ring, id(1), 1, &at(1), json!({"uid": "a"}))]);
        let stats = cache.apply_calendars(vec![], &[(cal(), 0)]);
        assert_eq!(stats.skipped, 1);
        let stats = cache.apply_calendars(vec![], &[(cal(), 2)]);
        assert_eq!(stats.removed, 1);
        assert_eq!(cache.row_count(), 0);
        assert!(cache.index(&cal()).is_none());
        assert_eq!(cache.render_cache_len(), 0);
    }

    #[test]
    fn older_calendar_rows_are_skipped() {
        let ring = ring();
        let mut cache = loaded(vec![]);
        let older = CachedCalendar::from_row(&ring, calendar_row(&ring, cal(), 0)).unwrap();
        assert_eq!(cache.apply_calendars(vec![older], &[]).skipped, 1);
        let foreign = CachedCalendar::from_row(&ring_with([3u8; 32]), calendar_row(&ring, id(0xc2), 1)).unwrap();
        assert_eq!(cache.apply_calendars(vec![foreign], &[]).undecryptable, 1);
        assert_eq!(cache.undecryptable_count(), 1);
        assert_eq!(cache.reopen_calendars(&ring), 1);
        assert_eq!(cache.undecryptable_count(), 0);
        assert_eq!(cache.calendar_ids(), vec![cal(), id(0xc2)]);
    }

    #[test]
    fn full_syncs_drop_unseen_rows() {
        let ring = ring();
        let mut cache = loaded(vec![
            sealed(&ring, id(1), 1, &at(1), json!({"uid": "a"})),
            sealed(&ring, id(2), 1, &at(2), json!({"uid": "b"})),
        ]);
        let seen: HashSet<Uuid> = [id(2)].into_iter().collect();
        assert_eq!(cache.retain_events(&seen), 1);
        cache.reindex(&ring, &FakeCodec, now_ms());
        assert_eq!(hrefs(&cache), vec!["b.ics".to_string()]);
        assert_eq!(cache.retain_calendars(&HashSet::new()), 1);
        assert_eq!(cache.row_count(), 0);
    }

    #[test]
    fn keyring_reload_recovers_rows() {
        let other = ring_with([9u8; 32]);
        let mut cache = loaded(vec![sealed(&other, id(1), 1, &at(1), json!({"uid": "late"}))]);
        assert_eq!(cache.undecryptable_count(), 1);
        assert!(hrefs(&cache).is_empty());
        let mut rows = cache.undecryptable_rows();
        decode_event_rows(&other, &FakeCodec, &mut rows);
        cache.apply_events(rows, &[]);
        cache.reindex(&other, &FakeCodec, now_ms());
        assert_eq!(cache.undecryptable_count(), 0);
        assert_eq!(hrefs(&cache), vec!["late.ics".to_string()]);
    }

    #[test]
    fn stale_cursors_force_a_rebuild() {
        let now = ms("2026-11-25T00:00:00Z");
        assert!(CalendarCache::is_stale_cursor(None, now));
        let cursor = |at: &str| SyncCursor {
            server_time: at.into(),
            cursor_id: None,
        };
        assert!(!CalendarCache::is_stale_cursor(Some(&cursor("2026-11-20T00:00:00Z")), now));
        assert!(CalendarCache::is_stale_cursor(Some(&cursor("2026-11-01T00:00:00Z")), now));
        assert!(CalendarCache::is_stale_cursor(Some(&cursor("yesterday")), now));
    }

    #[test]
    fn unreadable_calendars_keep_no_names() {
        let ring = ring();
        let calendar = CachedCalendar::from_row(&ring, calendar_row(&ring, cal(), 1)).unwrap();
        assert!(calendar.readable);
        assert_eq!(calendar.color.as_deref(), Some("#00f"));
        let foreign = CachedCalendar::from_row(&ring_with([3u8; 32]), calendar_row(&ring, cal(), 1)).unwrap();
        assert!(!foreign.readable && foreign.name.is_none());
        let mut deleted = calendar_row(&ring, cal(), 2);
        deleted.deleted = true;
        assert!(CachedCalendar::from_row(&ring, deleted).is_none());
        let failure = SyncFailure::Api(CalendarApiError::Status(500));
        assert!(!format!("{}", failure).contains("Work"));
    }

    #[test]
    fn sources_never_touch_disk() {
        let needles = [
            concat!("std", "::fs"),
            concat!("temp", "file"),
            concat!("rus", "qlite"),
            concat!("File", "::create"),
            concat!("Open", "Options"),
        ];
        let sources = [
            ("cache", include_str!("cache.rs")),
            ("api", include_str!("api.rs")),
            ("codec", include_str!("codec.rs")),
            ("crypto", include_str!("crypto.rs")),
            ("keys", include_str!("keys.rs")),
            ("mod", include_str!("mod.rs")),
            ("store", include_str!("store.rs")),
            ("codec_ics", include_str!("codec_ics.rs")),
            ("caldav_mod", include_str!("../dav/caldav/mod.rs")),
            ("caldav_paths", include_str!("../dav/caldav/paths.rs")),
            ("caldav_xml", include_str!("../dav/caldav/xml.rs")),
            ("caldav_props", include_str!("../dav/caldav/props.rs")),
            ("caldav_report", include_str!("../dav/caldav/report.rs")),
            ("caldav_handlers", include_str!("../dav/caldav/handlers.rs")),
            ("caldav_errors", include_str!("../dav/caldav/errors.rs")),
        ];
        for (name, source) in sources {
            for needle in needles {
                assert!(!source.contains(needle), "{} uses {}", name, needle);
            }
        }
    }

    #[tokio::test]
    async fn freshness_is_single_flight() {
        let fresh = Arc::new(Freshness::default());
        let runs = Arc::new(AtomicUsize::new(0));
        let mut handles = Vec::new();
        for _ in 0..8 {
            let fresh = fresh.clone();
            let runs = runs.clone();
            handles.push(tokio::spawn(async move {
                fresh
                    .ensure_fresh(Duration::from_secs(60), || async {
                        runs.fetch_add(1, Ordering::SeqCst);
                        tokio::time::sleep(Duration::from_millis(20)).await;
                        Ok::<(), ()>(())
                    })
                    .await
                    .unwrap()
            }));
        }
        let mut ran = 0;
        for handle in handles {
            ran += handle.await.unwrap() as usize;
        }
        assert_eq!((ran, runs.load(Ordering::SeqCst)), (1, 1));
        fresh.invalidate().await;
        assert!(fresh.ensure_fresh(Duration::from_secs(60), || async { Ok::<(), ()>(()) }).await.unwrap());
        assert!(fresh.ensure_fresh(Duration::ZERO, || async { Ok::<(), ()>(()) }).await.unwrap());
        assert_eq!(fresh.ensure_fresh(Duration::ZERO, || async { Err::<(), u8>(4) }).await, Err(4));
        assert!(fresh.ensure_fresh(Duration::from_secs(60), || async { Ok::<(), ()>(()) }).await.unwrap());
    }

    #[tokio::test(start_paused = true)]
    async fn marking_the_copy_old_never_waits_for_a_running_sync() {
        let fresh = Arc::new(Freshness::default());
        let (started, release) = (Arc::new(tokio::sync::Notify::new()), Arc::new(tokio::sync::Notify::new()));
        let running = {
            let (fresh, started, release) = (fresh.clone(), started.clone(), release.clone());
            tokio::spawn(async move {
                fresh
                    .ensure_fresh(Duration::from_secs(60), || async {
                        started.notify_one();
                        release.notified().await;
                        Ok::<(), ()>(())
                    })
                    .await
            })
        };
        started.notified().await;
        let marked = tokio::time::timeout(Duration::from_secs(1), fresh.invalidate()).await;
        assert!(marked.is_ok(), "marking waited for the sync");
        release.notify_one();
        assert_eq!(running.await.unwrap(), Ok(true));
        assert!(fresh.ensure_fresh(Duration::from_secs(60), || async { Ok::<(), ()>(()) }).await.unwrap());
        assert!(!fresh.ensure_fresh(Duration::from_secs(60), || async { Ok::<(), ()>(()) }).await.unwrap());
    }

    #[derive(Default)]
    struct Backend {
        calls: Vec<String>,
        expire_delta: bool,
        delta: Vec<Value>,
    }

    type Shared = Arc<tokio::sync::Mutex<Backend>>;

    fn event_value(row: &EventRow) -> Value {
        serde_json::to_value(row).unwrap()
    }

    fn now_rfc3339() -> String {
        chrono::Utc::now().to_rfc3339()
    }

    async fn serve(app: Router) -> ApiClient {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        ApiClient::new_with_base_url(&format!("http://127.0.0.1:{}", port))
    }

    async fn mock(state: Shared) -> ApiClient {
        let ring = ring();
        let calendar = serde_json::to_value(calendar_row(&ring, cal(), 1)).unwrap();
        let page_one: Vec<Value> = (1..=2u32)
            .map(|n| event_value(&sealed(&ring, id(n as u128), 1, &at(n), json!({"uid": format!("e{}", n)}))))
            .collect();
        let page_two = vec![event_value(&sealed(&ring, id(3), 1, &at(3), json!({"uid": "e3"})))];
        let calendars = get(move |State(state): State<Shared>, Query(q): Query<HashMap<String, String>>| {
            let calendar = calendar.clone();
            async move {
                state.lock().await.calls.push(format!("calendars since={}", q.contains_key("since")));
                Json(json!({"calendars": [calendar], "server_time": now_rfc3339(), "has_more": false}))
            }
        });
        let events = get(move |State(state): State<Shared>, Query(q): Query<HashMap<String, String>>| {
            let page_one = page_one.clone();
            let page_two = page_two.clone();
            async move {
                let mut backend = state.lock().await;
                if q.contains_key("since") {
                    backend.calls.push("delta".into());
                    if backend.expire_delta {
                        backend.expire_delta = false;
                        return (
                            AxumStatus::BAD_REQUEST,
                            Json(json!({"error": "cursor expired", "code": "SYNC_CURSOR_EXPIRED"})),
                        )
                            .into_response();
                    }
                    let events = std::mem::take(&mut backend.delta);
                    return Json(json!({"events": events, "server_time": now_rfc3339(), "has_more": false}))
                        .into_response();
                }
                let second = q.get("cursor").map(String::as_str) == Some("p2");
                backend.calls.push(format!("page second={}", second));
                if second {
                    Json(json!({"events": page_two, "server_time": now_rfc3339(), "has_more": false})).into_response()
                } else {
                    Json(json!({"events": page_one, "server_time": now_rfc3339(), "has_more": true, "next_cursor": "p2"}))
                        .into_response()
                }
            }
        });
        let app = Router::new()
            .route("/calendar/v1/calendars", calendars)
            .route("/calendar/v1/events", events)
            .with_state(state);
        serve(app).await
    }

    #[tokio::test]
    async fn sync_rounds_follow_the_backend() {
        let state: Shared = Arc::default();
        let api = mock(state.clone()).await;
        let sync = CalendarSync::new();
        let ring = Arc::new(ring());
        let codec: Arc<dyn CalendarCodec> = Arc::new(FakeCodec);

        let report = sync.sync_round(&api, "tok", ring.clone(), codec.clone()).await.unwrap();
        assert_eq!((report.calendars.upserted, report.events.upserted), (1, 3));
        assert!(!report.rebuilt && !report.needs_key_refresh());
        {
            let cache = sync.cache.read().await;
            assert_eq!(hrefs(&cache), vec!["e1.ics", "e2.ics", "e3.ics"]);
            assert!(cache.events_cursor().unwrap().cursor_id.is_none());
            assert!(cache.last_sync_ms().is_some());
        }

        state.lock().await.delta = vec![event_value(&tombstone(id(2), 2))];
        let report = sync.sync_round(&api, "tok", ring.clone(), codec.clone()).await.unwrap();
        assert_eq!(report.events.removed, 1);
        assert_eq!(hrefs(&*sync.cache.read().await), vec!["e1.ics", "e3.ics"]);

        let epoch = sync.cache.read().await.epoch().to_string();
        state.lock().await.expire_delta = true;
        let report = sync.sync_round(&api, "tok", ring.clone(), codec.clone()).await.unwrap();
        assert!(report.rebuilt);
        {
            let cache = sync.cache.read().await;
            assert_eq!(cache.epoch(), epoch);
            assert_eq!(hrefs(&cache), vec!["e1.ics", "e2.ics", "e3.ics"]);
        }

        let calls = state.lock().await.calls.clone();
        assert_eq!(
            calls,
            vec![
                "calendars since=false",
                "page second=false",
                "page second=true",
                "calendars since=true",
                "delta",
                "calendars since=true",
                "delta",
                "calendars since=false",
                "page second=false",
                "page second=true",
            ]
        );

        assert!(sync.ensure_fresh(&api, "tok", ring.clone(), codec.clone()).await.unwrap());
        let before = state.lock().await.calls.len();
        assert!(!sync.ensure_fresh(&api, "tok", ring.clone(), codec.clone()).await.unwrap());
        assert_eq!(state.lock().await.calls.len(), before);

        sync.wipe().await;
        assert_eq!(sync.cache.read().await.row_count(), 0);
        assert!(sync.ensure_fresh(&api, "tok", ring, codec).await.unwrap());
        assert_eq!(sync.cache.read().await.row_count(), 3);
    }

    #[test]
    fn failed_syncs_back_off_and_reset_on_success() {
        let now = Instant::now();
        let mut backoff = Backoff::default();
        assert!(backoff.active(now).is_none());
        backoff.record(&SyncFailure::Unavailable, now);
        assert!(matches!(backoff.active(now), Some(SyncFailure::Retryable { retry_after: Some(5) })));
        assert!(backoff.active(now + Duration::from_secs(5)).is_none());
        for _ in 0..30 {
            backoff.record(&SyncFailure::Stopped, now);
        }
        assert!(backoff.active(now + BACKOFF_MAX - Duration::from_secs(1)).is_some());
        assert!(backoff.active(now + BACKOFF_MAX).is_none());
        backoff.clear();
        backoff.record(&SyncFailure::Retryable { retry_after: Some(90) }, now);
        assert!(backoff.active(now + Duration::from_secs(89)).is_some());
        backoff.record(&SyncFailure::Retryable { retry_after: Some(u64::MAX) }, now);
        assert!(backoff.active(now + Duration::from_secs(RETRY_AFTER_MAX_SECS)).is_none());
        backoff.clear();
        backoff.record(&SyncFailure::Revoked, now);
        assert!(matches!(backoff.active(now + Duration::from_secs(60)), Some(SyncFailure::Revoked)));
    }

    #[tokio::test]
    async fn a_failing_backend_is_not_hammered() {
        let hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counter = hits.clone();
        let app = Router::new().route(
            "/calendar/v1/calendars",
            get(move || {
                let counter = counter.clone();
                async move {
                    counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    (AxumStatus::INTERNAL_SERVER_ERROR, "down").into_response()
                }
            }),
        );
        let api = serve(app).await;
        let sync = CalendarSync::new();
        let ring = Arc::new(ring());
        let codec: Arc<dyn CalendarCodec> = Arc::new(FakeCodec);
        for _ in 0..20 {
            assert!(sync.ensure_fresh(&api, "tok", ring.clone(), codec.clone()).await.is_err());
        }
        assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn losing_the_plan_clears_decrypted_events() {
        let app = Router::new().route(
            "/calendar/v1/calendars",
            get(|| async {
                (
                    AxumStatus::FORBIDDEN,
                    Json(json!({"error": "plan_upgrade_required", "message": "upgrade"})),
                )
                    .into_response()
            }),
        );
        let api = serve(app).await;
        let sync = CalendarSync::new();
        let ring = Arc::new(ring());
        *sync.cache.write().await = loaded(vec![sealed(&ring, id(1), 1, &at(1), json!({"uid": "a"}))]);
        let codec: Arc<dyn CalendarCodec> = Arc::new(FakeCodec);
        assert!(matches!(
            sync.ensure_fresh(&api, "tok", ring.clone(), codec.clone()).await,
            Err(SyncFailure::Revoked)
        ));
        let cache = sync.cache.read().await;
        assert!(cache.row(&id(1)).is_none());
        assert!(cache.index(&cal()).is_none());
    }

    #[tokio::test]
    async fn a_delta_page_that_does_not_advance_stops() {
        let hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counter = hits.clone();
        let stuck = json!({"calendars": [], "server_time": "2026-11-30T00:00:00Z", "has_more": true});
        let app = Router::new().route(
            "/calendar/v1/calendars",
            get(move || {
                let counter = counter.clone();
                let stuck = stuck.clone();
                async move {
                    counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    Json(stuck).into_response()
                }
            }),
        );
        let api = serve(app).await;
        let sync = CalendarSync::new();
        let result = sync.sync_round(&api, "tok", Arc::new(ring()), Arc::new(FakeCodec)).await;
        assert!(matches!(result, Err(SyncFailure::Retryable { .. })));
        assert!(hits.load(std::sync::atomic::Ordering::SeqCst) <= 2);
    }

    #[tokio::test]
    async fn missing_backend_routes_are_reported() {
        let api = serve(Router::new()).await;
        let sync = CalendarSync::new();
        let result = sync.sync_round(&api, "tok", Arc::new(ring()), Arc::new(FakeCodec)).await;
        assert!(matches!(result, Err(SyncFailure::Unavailable)));
        assert_eq!(sync.cache.read().await.row_count(), 0);
    }

    #[tokio::test]
    async fn snapshots_need_a_server_time() {
        let app = Router::new()
            .route("/calendar/v1/calendars", get(|| async { Json(json!({"calendars": [], "has_more": false})) }))
            .route("/calendar/v1/events", get(|| async { Json(json!({"events": [], "has_more": false})) }));
        let api = serve(app).await;
        let sync = CalendarSync::new();
        let result = sync.sync_round(&api, "tok", Arc::new(ring()), Arc::new(FakeCodec)).await;
        assert!(matches!(result, Err(SyncFailure::Retryable { .. })));
    }
}
