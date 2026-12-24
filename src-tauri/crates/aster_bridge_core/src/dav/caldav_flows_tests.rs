//
// Aster Communications Inc.
//
// Copyright (c) 2026 Aster Communications Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later
//
use std::collections::HashMap;
use std::sync::{Arc, Mutex as StdMutex};

use axum::extract::{Path, Query, State};
use axum::http::{header, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use chrono::{DateTime, SecondsFormat, Utc};
use serde_json::{json, Value};
use tokio::sync::RwLock;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::api_client::ApiClient;
use crate::auth::app_passwords::AppPasswords;
use crate::auth::session::Session;
use crate::calendar::api::{CalendarRow, EventRow};
use crate::calendar::codec::{encode_payload, BlobMap, CalendarCodec};
use crate::calendar::codec_ics::IcsCodec;
use crate::calendar::crypto::{decrypt_blob, encrypt_blob, Binding};
use crate::calendar::keys::CalendarKeyring;
use crate::calendar::store::{CalendarStore, MATCH_CHUNK_GROUPS};
use crate::crypto::account_key::{AccountKey, AccountKeyring};
use crate::dav::server::build_app_with_calendar;

pub(crate) const KEY: [u8; 32] = [7u8; 32];
const OTHER_KEY: [u8; 32] = [3u8; 32];
const PASSWORD: &str = "abcd-efgh-ijkl-mnop";

pub(crate) fn ring_with(current: [u8; 32]) -> CalendarKeyring {
    let key: AccountKey = Zeroizing::new(current);
    CalendarKeyring::from_parts(
        &AccountKeyring {
            current: Some(key.clone()),
            all: vec![key],
        },
        &[],
    )
}

pub(crate) fn as_map(value: Value) -> BlobMap {
    match value {
        Value::Object(map) => map,
        _ => panic!("object expected"),
    }
}

pub(crate) struct StoredEvent {
    pub(crate) row: EventRow,
    pub(crate) changed_at: i64,
}

pub(crate) struct Backend {
    pub(crate) base: DateTime<Utc>,
    pub(crate) clock: i64,
    pub(crate) calendars: Vec<CalendarRow>,
    pub(crate) events: HashMap<Uuid, StoredEvent>,
    pub(crate) ops: Vec<(String, String)>,
    pub(crate) calls: Vec<String>,
    pub(crate) conflict_once: bool,
    pub(crate) expire_delta: bool,
    pub(crate) batch_fault: Option<(StatusCode, Option<u64>, Value)>,
    pub(crate) batch_reply_lost: bool,
}

pub(crate) type Shared = Arc<StdMutex<Backend>>;

impl Backend {
    pub(crate) fn new() -> Self {
        Self {
            base: Utc::now() - chrono::Duration::hours(1),
            clock: 0,
            calendars: Vec::new(),
            events: HashMap::new(),
            ops: Vec::new(),
            calls: Vec::new(),
            conflict_once: false,
            expire_delta: false,
            batch_fault: None,
            batch_reply_lost: false,
        }
    }

    fn time_at(&self, clock: i64) -> String {
        (self.base + chrono::Duration::seconds(clock)).to_rfc3339_opts(SecondsFormat::Secs, true)
    }

    fn now(&self) -> String {
        self.time_at(self.clock)
    }

    pub(crate) fn tick(&mut self) -> String {
        self.clock += 1;
        self.now()
    }

    fn since(&self, value: &str) -> i64 {
        DateTime::parse_from_rfc3339(value)
            .map(|at| (at.with_timezone(&Utc) - self.base).num_seconds())
            .unwrap_or(i64::MIN)
    }

    fn touch(&mut self, id: Uuid) {
        let at = self.tick();
        let clock = self.clock;
        if let Some(stored) = self.events.get_mut(&id) {
            stored.row.version += 1;
            stored.row.updated_at = at;
            stored.changed_at = clock;
        }
    }

    fn conflict(&self, target: Option<Uuid>) -> Response {
        let event = target
            .and_then(|id| self.events.get(&id))
            .map(|stored| serde_json::to_value(&stored.row).unwrap())
            .unwrap_or(Value::Null);
        (StatusCode::CONFLICT, Json(json!({"error": "conflict", "event": event}))).into_response()
    }

    fn apply(&mut self, op: &Value) -> Value {
        let at = self.tick();
        let clock = self.clock;
        let text = |key: &str| op.get(key).and_then(Value::as_str).map(str::to_string);
        let kind = text("op").unwrap_or_default();
        let id = text("event_id")
            .or_else(|| text("id"))
            .and_then(|raw| Uuid::parse_str(&raw).ok())
            .unwrap_or_else(Uuid::new_v4);
        match kind.as_str() {
            "create" => {
                let calendar_id = text("calendar_id").and_then(|raw| Uuid::parse_str(&raw).ok()).unwrap();
                self.events.insert(
                    id,
                    StoredEvent {
                        row: EventRow {
                            id,
                            calendar_id,
                            encrypted_blob: text("encrypted_blob"),
                            blob_nonce: text("blob_nonce"),
                            created_at: Some(at.clone()),
                            updated_at: at.clone(),
                            version: 1,
                            deleted: false,
                        },
                        changed_at: clock,
                    },
                );
            }
            "update" => {
                let stored = self.events.get_mut(&id).unwrap();
                stored.row.encrypted_blob = text("encrypted_blob");
                stored.row.blob_nonce = text("blob_nonce");
                stored.row.version += 1;
                stored.row.updated_at = at.clone();
                stored.changed_at = clock;
            }
            "delete" => {
                let stored = self.events.get_mut(&id).unwrap();
                stored.row.encrypted_blob = None;
                stored.row.blob_nonce = None;
                stored.row.deleted = true;
                stored.row.version += 1;
                stored.row.updated_at = at.clone();
                stored.changed_at = clock;
            }
            _ => panic!("unknown batch op"),
        }
        let version = self.events[&id].row.version;
        json!({"event_id": id, "updated_at": at, "version": version})
    }
}

async fn list_calendars(State(shared): State<Shared>) -> Response {
    let mut backend = shared.lock().unwrap();
    backend.calls.push("calendars".into());
    let calendars: Vec<Value> = backend
        .calendars
        .iter()
        .map(|row| serde_json::to_value(row).unwrap())
        .collect();
    Json(json!({"calendars": calendars, "server_time": backend.now(), "has_more": false})).into_response()
}

async fn list_events(State(shared): State<Shared>, Query(query): Query<HashMap<String, String>>) -> Response {
    let mut backend = shared.lock().unwrap();
    let events: Vec<Value> = match query.get("since") {
        Some(since) => {
            if backend.expire_delta {
                backend.expire_delta = false;
                backend.calls.push("delta expired".into());
                return (
                    StatusCode::BAD_REQUEST,
                    Json(json!({"error": "cursor expired", "code": "SYNC_CURSOR_EXPIRED"})),
                )
                    .into_response();
            }
            backend.calls.push("delta".into());
            let since = backend.since(since);
            backend
                .events
                .values()
                .filter(|stored| stored.changed_at > since)
                .map(|stored| serde_json::to_value(&stored.row).unwrap())
                .collect()
        }
        None => {
            backend.calls.push("full".into());
            backend
                .events
                .values()
                .filter(|stored| !stored.row.deleted)
                .map(|stored| serde_json::to_value(&stored.row).unwrap())
                .collect()
        }
    };
    Json(json!({"events": events, "server_time": backend.now(), "has_more": false})).into_response()
}

async fn batch_events(State(shared): State<Shared>, Json(body): Json<Value>) -> Response {
    let mut backend = shared.lock().unwrap();
    backend.calls.push("batch".into());
    let ops = body
        .get("operations")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    for op in &ops {
        let kind = op.get("op").and_then(Value::as_str).unwrap_or("").to_string();
        let id = op
            .get("event_id")
            .or_else(|| op.get("id"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        backend.ops.push((kind, id));
    }
    if let Some((status, retry_after, body)) = backend.batch_fault.take() {
        let mut response = (status, Json(body)).into_response();
        if let Some(seconds) = retry_after {
            response
                .headers_mut()
                .insert(header::RETRY_AFTER, seconds.to_string().parse().unwrap());
        }
        return response;
    }
    let target = ops
        .iter()
        .find_map(|op| op.get("event_id").and_then(Value::as_str))
        .and_then(|raw| Uuid::parse_str(raw).ok());
    if backend.conflict_once {
        backend.conflict_once = false;
        if let Some(id) = target {
            backend.touch(id);
        }
        return backend.conflict(target);
    }
    for op in &ops {
        let id = op
            .get("event_id")
            .and_then(Value::as_str)
            .and_then(|raw| Uuid::parse_str(raw).ok());
        let expected = op.get("expected_version").and_then(Value::as_i64);
        if let (Some(id), Some(expected)) = (id, expected) {
            let current = backend.events.get(&id).map(|stored| stored.row.version);
            if current != Some(expected) {
                return backend.conflict(Some(id));
            }
        }
    }
    let results: Vec<Value> = ops.iter().map(|op| backend.apply(op)).collect();
    if std::mem::take(&mut backend.batch_reply_lost) {
        return StatusCode::BAD_GATEWAY.into_response();
    }
    Json(json!({"results": results})).into_response()
}

async fn update_calendar(State(shared): State<Shared>, Path(id): Path<Uuid>, Json(body): Json<Value>) -> Response {
    let mut backend = shared.lock().unwrap();
    backend.calls.push("calendar update".into());
    let at = backend.tick();
    let Some(row) = backend.calendars.iter_mut().find(|row| row.id == id) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    if body.get("expected_version").and_then(Value::as_i64) != Some(row.version) {
        return (StatusCode::CONFLICT, Json(json!({"error": "conflict"}))).into_response();
    }
    row.encrypted_blob = body.get("encrypted_blob").and_then(Value::as_str).map(str::to_string);
    row.blob_nonce = body.get("blob_nonce").and_then(Value::as_str).map(str::to_string);
    row.version += 1;
    row.updated_at = at.clone();
    Json(json!({"id": id, "success": true, "updated_at": at, "version": row.version})).into_response()
}

pub(crate) fn sealed_calendar(ring: &CalendarKeyring, id: Uuid, at: &str) -> CalendarRow {
    named_calendar(ring, id, "Work", at)
}

pub(crate) fn named_calendar(ring: &CalendarKeyring, id: Uuid, name: &str, at: &str) -> CalendarRow {
    let blob = as_map(json!({"name": name, "color": "#3366FF"}));
    let sealed = encrypt_blob(ring, &encode_payload(&blob), &Binding::calendar(id), None).unwrap();
    CalendarRow {
        id,
        encrypted_blob: Some(sealed.encrypted_blob),
        blob_nonce: Some(sealed.blob_nonce),
        is_visible: Some(true),
        is_default: Some(true),
        created_at: Some(at.to_string()),
        updated_at: at.to_string(),
        version: 1,
        deleted: false,
    }
}

pub(crate) fn web_event(uid: &str, title: &str, starts_at: &str, ends_at: &str) -> BlobMap {
    as_map(json!({
        "uid": uid,
        "title": title,
        "description": "",
        "location": "",
        "starts_at": starts_at,
        "ends_at": ends_at,
        "is_all_day": false,
        "status": "confirmed",
        "attendees": [],
        "tags": [],
        "reminder_minutes": null,
        "availability": "busy",
        "visibility": "default",
        "conference_url": "",
        "sequence": 0,
        "organizer_email": null,
        "recurrence": null,
        "recurrence_exceptions": []
    }))
}

pub(crate) fn sealed_event(ring: &CalendarKeyring, calendar_id: Uuid, id: Uuid, blob: &BlobMap, at: &str) -> EventRow {
    let sealed = encrypt_blob(ring, &encode_payload(blob), &Binding::event(calendar_id, id), None).unwrap();
    EventRow {
        id,
        calendar_id,
        encrypted_blob: Some(sealed.encrypted_blob),
        blob_nonce: Some(sealed.blob_nonce),
        created_at: Some(at.to_string()),
        updated_at: at.to_string(),
        version: 1,
        deleted: false,
    }
}

fn test_session() -> Session {
    Session {
        data_kek: Some(Zeroizing::new(STANDARD.encode([5u8; 32]))),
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
    }
}

struct Reply {
    status: u16,
    headers: reqwest::header::HeaderMap,
    body: String,
}

impl Reply {
    fn header(&self, name: &str) -> Option<String> {
        self.headers
            .get(name)
            .and_then(|value| value.to_str().ok())
            .map(str::to_string)
    }

    fn response_for(&self, href: &str) -> Option<String> {
        let needle = format!("<D:href>{}</D:href>", href);
        self.body
            .split("<D:response>")
            .skip(1)
            .find(|chunk| chunk.contains(&needle))
            .map(str::to_string)
    }

    fn between(&self, open: &str, close: &str) -> Option<String> {
        let start = self.body.find(open)? + open.len();
        let end = self.body[start..].find(close)? + start;
        Some(self.body[start..end].to_string())
    }
}

pub(crate) fn calendar_api(shared: Shared) -> Router {
    Router::new()
        .route("/calendar/v1/calendars", get(list_calendars))
        .route("/calendar/v1/calendars/:id", put(update_calendar))
        .route("/calendar/v1/events", get(list_events))
        .route("/calendar/v1/events/batch", post(batch_events))
        .with_state(shared)
}

struct Harness {
    base: String,
    auth: String,
    cal: Uuid,
    web_1: Uuid,
    web_2: Uuid,
    backend: Shared,
    store: Arc<CalendarStore>,
    http: reqwest::Client,
    _dir: tempfile::TempDir,
}

impl Harness {
    async fn start() -> Self {
        let ring = ring_with(KEY);
        let cal = Uuid::new_v4();
        let web_1 = Uuid::new_v4();
        let web_2 = Uuid::new_v4();
        let mut backend = Backend::new();
        let at = backend.tick();
        backend.calendars.push(sealed_calendar(&ring, cal, &at));
        for (id, blob) in [
            (
                web_1,
                web_event("web-1", "Planning", "2026-12-01T09:00:00.000Z", "2026-12-01T10:00:00.000Z"),
            ),
            (
                web_2,
                web_event("web-2", "Review", "2027-01-15T14:00:00.000Z", "2027-01-15T15:00:00.000Z"),
            ),
        ] {
            let at = backend.tick();
            let clock = backend.clock;
            backend.events.insert(
                id,
                StoredEvent {
                    row: sealed_event(&ring, cal, id, &blob, &at),
                    changed_at: clock,
                },
            );
        }
        let backend: Shared = Arc::new(StdMutex::new(backend));

        let api = calendar_api(backend.clone());
        let api_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let api_port = api_listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let _ = axum::serve(api_listener, api).await;
        });
        let client = Arc::new(ApiClient::new_with_base_url(&format!("http://127.0.0.1:{}", api_port)));

        let dir = tempfile::tempdir().unwrap();
        let db = Arc::new(crate::db::Database::open_with_key(dir.path(), &[9u8; 32]).unwrap());
        let passwords = Arc::new(AppPasswords::new(db));
        let _ = passwords.store("test", PASSWORD).unwrap();
        let session = Arc::new(RwLock::new(test_session()));

        let codec: Arc<dyn CalendarCodec> = Arc::new(IcsCodec);
        let store = Arc::new(CalendarStore::with_keyring(
            client.clone(),
            session.clone(),
            codec,
            ring_with(KEY),
        ));

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let app = build_app_with_calendar(session, client, passwords, port, false, Some(store.clone()));
        tokio::spawn(async move {
            let _ = crate::http_listener::serve(listener, crate::conn_limit::Protocol::Dav, app, None).await;
        });

        Self {
            base: format!("http://127.0.0.1:{}", port),
            auth: format!(
                "Basic {}",
                STANDARD.encode(format!("tester@aster.test:{}", PASSWORD).as_bytes())
            ),
            cal,
            web_1,
            web_2,
            backend,
            store,
            http: reqwest::Client::builder()
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .unwrap(),
            _dir: dir,
        }
    }

    fn collection(&self) -> String {
        format!("/calendars/user/{}/", self.cal)
    }

    fn object(&self, name: &str) -> String {
        format!("/calendars/user/{}/{}", self.cal, name)
    }

    async fn call(&self, method: &str, path: &str, headers: &[(&str, &str)], body: Vec<u8>, authed: bool) -> Reply {
        let mut request = self.http.request(
            reqwest::Method::from_bytes(method.as_bytes()).unwrap(),
            format!("{}{}", self.base, path),
        );
        if authed {
            request = request.header(reqwest::header::AUTHORIZATION, &self.auth);
        }
        for (name, value) in headers {
            request = request.header(*name, *value);
        }
        let response = request.body(body).send().await.unwrap();
        let status = response.status().as_u16();
        let headers = response.headers().clone();
        let bytes = response.bytes().await.unwrap();
        Reply {
            status,
            headers,
            body: String::from_utf8_lossy(&bytes).to_string(),
        }
    }

    async fn xml(&self, method: &str, path: &str, depth: Option<&str>, body: &str) -> Reply {
        let mut headers = vec![("content-type", "application/xml; charset=utf-8")];
        if let Some(depth) = depth {
            headers.push(("depth", depth));
        }
        self.call(method, path, &headers, body.as_bytes().to_vec(), true).await
    }

    async fn put_ics(&self, name: &str, ics: &str, extra: &[(&str, &str)]) -> Reply {
        let mut headers = vec![("content-type", "text/calendar; charset=utf-8")];
        headers.extend_from_slice(extra);
        self.call("PUT", &self.object(name), &headers, ics.as_bytes().to_vec(), true)
            .await
    }

    async fn get(&self, name: &str) -> Reply {
        self.call("GET", &self.object(name), &[], Vec::new(), true).await
    }

    async fn delete(&self, name: &str, extra: &[(&str, &str)]) -> Reply {
        self.call("DELETE", &self.object(name), extra, Vec::new(), true).await
    }

    async fn sync(&self, token: &str) -> Reply {
        let body = format!(
            r#"<?xml version="1.0" encoding="utf-8"?><D:sync-collection xmlns:D="DAV:"><D:sync-token>{}</D:sync-token><D:sync-level>1</D:sync-level><D:prop><D:getetag/></D:prop></D:sync-collection>"#,
            token
        );
        self.xml("REPORT", &self.collection(), Some("0"), &body).await
    }

    async fn calendar_tags(&self) -> Reply {
        self.xml(
            "PROPFIND",
            &self.collection(),
            Some("0"),
            r#"<?xml version="1.0" encoding="utf-8"?><D:propfind xmlns:D="DAV:" xmlns:CS="http://calendarserver.org/ns/"><D:prop><CS:getctag/><D:sync-token/></D:prop></D:propfind>"#,
        )
        .await
    }

    fn ops(&self) -> Vec<(String, String)> {
        self.backend.lock().unwrap().ops.clone()
    }

    fn clear_ops(&self) {
        self.backend.lock().unwrap().ops.clear();
    }

    fn calls(&self) -> Vec<String> {
        self.backend.lock().unwrap().calls.clone()
    }

    fn stored_blob(&self, id: Uuid) -> Value {
        let backend = self.backend.lock().unwrap();
        let row = &backend.events[&id].row;
        let ring = ring_with(KEY);
        let opened = decrypt_blob(
            &ring,
            row.encrypted_blob.as_deref().unwrap(),
            row.blob_nonce.as_deref().unwrap(),
            &Binding::event(row.calendar_id, row.id),
        )
        .unwrap();
        serde_json::from_slice(&opened.plaintext).unwrap()
    }

    fn version(&self, id: Uuid) -> i64 {
        self.backend.lock().unwrap().events[&id].row.version
    }

    fn seed(&self, blob: &BlobMap) -> Uuid {
        let ring = ring_with(KEY);
        let mut backend = self.backend.lock().unwrap();
        let id = Uuid::new_v4();
        let at = backend.tick();
        let clock = backend.clock;
        let row = sealed_event(&ring, self.cal, id, blob, &at);
        backend.events.insert(id, StoredEvent { row, changed_at: clock });
        id
    }

    fn reseal(&self, id: Uuid, blob: &BlobMap) {
        let ring = ring_with(KEY);
        let mut backend = self.backend.lock().unwrap();
        let at = backend.tick();
        let clock = backend.clock;
        let previous = &backend.events[&id].row;
        let version = previous.version + 1;
        let created_at = previous.created_at.clone();
        let mut row = sealed_event(&ring, self.cal, id, blob, &at);
        row.version = version;
        row.created_at = created_at;
        backend.events.insert(id, StoredEvent { row, changed_at: clock });
    }

    fn rows_for(&self, uid: &str) -> Vec<(Uuid, Value)> {
        let ids: Vec<Uuid> = {
            let backend = self.backend.lock().unwrap();
            backend
                .events
                .iter()
                .filter(|(_, stored)| !stored.row.deleted)
                .map(|(id, _)| *id)
                .collect()
        };
        ids.into_iter()
            .map(|id| (id, self.stored_blob(id)))
            .filter(|(_, blob)| blob["uid"] == json!(uid))
            .collect()
    }
}

fn mixed_ring() -> CalendarKeyring {
    let old: AccountKey = Zeroizing::new(KEY);
    let new: AccountKey = Zeroizing::new(OTHER_KEY);
    CalendarKeyring::from_parts(
        &AccountKeyring {
            current: Some(new.clone()),
            all: vec![old, new],
        },
        &[],
    )
}

fn series_with_override() -> String {
    vcalendar(&format!(
        "{}{}",
        vevent(
            "series-9",
            "20261201T080000Z",
            "20261201T083000Z",
            "Standup",
            "RRULE:FREQ=WEEKLY;COUNT=5\r\n"
        ),
        vevent(
            "series-9",
            "20261208T100000Z",
            "20261208T103000Z",
            "Standup moved",
            "RECURRENCE-ID:20261208T080000Z\r\n"
        )
    ))
}

fn vcalendar(inner: &str) -> String {
    format!("BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Flow Test//EN\r\n{inner}END:VCALENDAR\r\n")
}

fn vevent(uid: &str, start: &str, end: &str, summary: &str, extra: &str) -> String {
    format!(
        "BEGIN:VEVENT\r\nUID:{uid}\r\nDTSTAMP:20261101T000000Z\r\nDTSTART:{start}\r\nDTEND:{end}\r\nSUMMARY:{summary}\r\n{extra}END:VEVENT\r\n"
    )
}

fn simple(uid: &str, summary: &str) -> String {
    vcalendar(&vevent(uid, "20261203T090000Z", "20261203T100000Z", summary, ""))
}

fn multiget(hrefs: &[String]) -> String {
    let list: String = hrefs.iter().map(|href| format!("<D:href>{}</D:href>", href)).collect();
    format!(
        r#"<?xml version="1.0" encoding="utf-8"?><C:calendar-multiget xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav"><D:prop><D:getetag/><C:calendar-data/></D:prop>{}</C:calendar-multiget>"#,
        list
    )
}

#[tokio::test]
async fn apple_calendar_discovers_and_creates_an_event() {
    let h = Harness::start().await;

    let well_known = h.call("PROPFIND", "/.well-known/caldav", &[], Vec::new(), true).await;
    assert_eq!(well_known.status, 301);
    assert_eq!(well_known.header("location").as_deref(), Some("/"));

    let root = h
        .xml(
            "PROPFIND",
            "/",
            Some("0"),
            r#"<?xml version="1.0" encoding="utf-8"?><D:propfind xmlns:D="DAV:"><D:prop><D:current-user-principal/><D:principal-URL/></D:prop></D:propfind>"#,
        )
        .await;
    assert_eq!(root.status, 207);
    assert!(root.body.contains("/principals/user/"));

    let principal = h
        .xml(
            "PROPFIND",
            "/principals/user/",
            Some("0"),
            r#"<?xml version="1.0" encoding="utf-8"?><D:propfind xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav"><D:prop><C:calendar-home-set/><C:calendar-user-address-set/><D:displayname/></D:prop></D:propfind>"#,
        )
        .await;
    assert_eq!(principal.status, 207);
    assert!(principal.body.contains("<D:href>/calendars/user/</D:href>"));
    assert!(principal.body.contains("mailto:tester@aster.test"));

    let home = h
        .xml(
            "PROPFIND",
            "/calendars/user/",
            Some("1"),
            r#"<?xml version="1.0" encoding="utf-8"?><D:propfind xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav" xmlns:CS="http://calendarserver.org/ns/" xmlns:ICAL="http://apple.com/ns/ical/"><D:prop><D:resourcetype/><D:displayname/><CS:getctag/><C:supported-calendar-component-set/><ICAL:calendar-color/><D:current-user-privilege-set/></D:prop></D:propfind>"#,
        )
        .await;
    assert_eq!(home.status, 207);
    let calendar = home.response_for(&h.collection()).expect("calendar listed in home");
    assert!(calendar.contains("<C:calendar/>"));
    assert!(calendar.contains("Work"));
    assert!(calendar.contains("<C:comp name=\"VEVENT\"/>"));
    assert!(calendar.contains("write-content"));

    let listing = h
        .xml(
            "PROPFIND",
            &h.collection(),
            Some("1"),
            r#"<?xml version="1.0" encoding="utf-8"?><D:propfind xmlns:D="DAV:"><D:prop><D:getetag/><D:getcontenttype/></D:prop></D:propfind>"#,
        )
        .await;
    assert_eq!(listing.status, 207);
    assert!(listing.response_for(&h.object("web-1.ics")).is_some());
    assert!(listing.response_for(&h.object("web-2.ics")).is_some());

    let fetched = h
        .xml(
            "REPORT",
            &h.collection(),
            Some("1"),
            &multiget(&[h.object("web-1.ics"), h.object("missing.ics")]),
        )
        .await;
    assert_eq!(fetched.status, 207);
    let hit = fetched.response_for(&h.object("web-1.ics")).expect("hit");
    assert!(hit.contains("BEGIN:VCALENDAR"));
    assert!(hit.contains("UID:web-1"));
    assert!(hit.contains("SUMMARY:Planning"));
    let miss = fetched.response_for(&h.object("missing.ics")).expect("miss");
    assert!(miss.contains("HTTP/1.1 404 Not Found"));

    let created = h
        .put_ics("apple-1.ics", &simple("apple-1", "Dentist"), &[("if-none-match", "*")])
        .await;
    assert_eq!(created.status, 201);
    assert_eq!(h.ops().iter().filter(|(kind, _)| kind == "create").count(), 1);

    let got = h.get("apple-1.ics").await;
    assert_eq!(got.status, 200);
    assert!(got.body.contains("UID:apple-1"));
    assert!(got.body.contains("SUMMARY:Dentist"));
    assert!(got.header("etag").is_some());
    assert!(got.header("content-type").unwrap().starts_with("text/calendar"));

    let renamed = h
        .xml(
            "PROPPATCH",
            &h.collection(),
            None,
            r#"<?xml version="1.0" encoding="utf-8"?><D:propertyupdate xmlns:D="DAV:" xmlns:ICAL="http://apple.com/ns/ical/"><D:set><D:prop><D:displayname>Home</D:displayname><ICAL:calendar-color>#FF0000FF</ICAL:calendar-color></D:prop></D:set></D:propertyupdate>"#,
        )
        .await;
    assert_eq!(renamed.status, 207);
    assert!(renamed.body.contains("200 OK"));
    assert!(h.calls().iter().any(|call| call == "calendar update"));
}

fn propertyupdate(inner: &str) -> String {
    format!(
        r#"<?xml version="1.0" encoding="utf-8"?><D:propertyupdate xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav" xmlns:ICAL="http://apple.com/ns/ical/">{}</D:propertyupdate>"#,
        inner
    )
}

#[tokio::test]
async fn client_only_calendar_properties_are_accepted_without_a_write() {
    let h = Harness::start().await;
    let zone = "BEGIN:VCALENDAR&#13;\nVERSION:2.0&#13;\nBEGIN:VTIMEZONE&#13;\nTZID:Europe/Berlin&#13;\nEND:VTIMEZONE&#13;\nEND:VCALENDAR&#13;\n";
    let calls_before = h.calls().len();
    let body = propertyupdate(&format!(
        "<D:set><D:prop><ICAL:calendar-order>4</ICAL:calendar-order><C:calendar-description>Family</C:calendar-description><C:calendar-timezone>{zone}</C:calendar-timezone></D:prop></D:set><D:remove><D:prop><D:displayname/></D:prop></D:remove>"
    ));
    let reply = h.xml("PROPPATCH", &h.collection(), None, &body).await;
    assert_eq!(reply.status, 207);
    assert!(reply.body.contains("HTTP/1.1 200 OK"));
    assert!(!reply.body.contains("HTTP/1.1 403"));
    assert!(reply.body.contains("calendar-order"));
    assert!(reply.body.contains("calendar-timezone"));
    assert!(!h.calls()[calls_before..].iter().any(|call| call == "calendar update"));

    let mixed = propertyupdate(
        "<D:set><D:prop><ICAL:calendar-order>2</ICAL:calendar-order><D:displayname>Renamed</D:displayname></D:prop></D:set>",
    );
    let reply = h.xml("PROPPATCH", &h.collection(), None, &mixed).await;
    assert_eq!(reply.status, 207);
    assert!(!reply.body.contains("HTTP/1.1 403"));
    assert!(h.calls().iter().any(|call| call == "calendar update"));

    let protected = propertyupdate(
        "<D:set><D:prop><ICAL:calendar-order>1</ICAL:calendar-order><D:getetag>\"forged\"</D:getetag></D:prop></D:set>",
    );
    let calls_before = h.calls().len();
    let reply = h.xml("PROPPATCH", &h.collection(), None, &protected).await;
    assert_eq!(reply.status, 207);
    let forbidden = reply.body.split("<D:propstat>").find(|chunk| chunk.contains("HTTP/1.1 403")).unwrap();
    assert!(forbidden.contains("getetag"));
    assert!(!forbidden.contains("calendar-order"));
    assert!(reply.body.contains("424 Failed Dependency"));
    assert!(!h.calls()[calls_before..].iter().any(|call| call == "calendar update"));

    let bad_order = propertyupdate("<D:set><D:prop><ICAL:calendar-order>first</ICAL:calendar-order></D:prop></D:set>");
    let reply = h.xml("PROPPATCH", &h.collection(), None, &bad_order).await;
    assert_eq!(reply.status, 207);
    assert!(reply.body.contains("403 Forbidden"));

    let long = propertyupdate(&format!(
        "<D:set><D:prop><C:calendar-description>{}</C:calendar-description></D:prop></D:set>",
        "d".repeat(2000)
    ));
    let reply = h.xml("PROPPATCH", &h.collection(), None, &long).await;
    assert_eq!(reply.status, 207);
    assert!(reply.body.contains("403 Forbidden"));

    let remove_color = propertyupdate("<D:remove><D:prop><ICAL:calendar-color/></D:prop></D:remove>");
    let reply = h.xml("PROPPATCH", &h.collection(), None, &remove_color).await;
    assert!(reply.body.contains("403 Forbidden"));

    let missing = format!("/calendars/user/{}/", Uuid::new_v4());
    let order_only = propertyupdate("<D:set><D:prop><ICAL:calendar-order>3</ICAL:calendar-order></D:prop></D:set>");
    assert_eq!(h.xml("PROPPATCH", &missing, None, &order_only).await.status, 404);
    assert_eq!(h.xml("PROPPATCH", &missing, None, &propertyupdate("")).await.status, 404);
}

#[tokio::test]
async fn a_put_to_an_unusable_name_is_refused_with_a_reason() {
    let h = Harness::start().await;
    for name in ["noext", "a%20b.ics", "Event.ICS", ".hidden.ics", "a%2Fb.ics"] {
        let reply = h.put_ics(name, &simple("named-1", "Named"), &[]).await;
        assert_eq!(reply.status, 403, "{}", name);
        assert!(reply.body.contains("valid-calendar-object-resource"), "{}", name);
        assert!(h.ops().is_empty(), "{}", name);
        assert_eq!(h.get(name).await.status, 404, "{}", name);
        assert_eq!(h.delete(name, &[]).await.status, 404, "{}", name);
    }
    let elsewhere = format!("/calendars/user/{}/noext", Uuid::new_v4());
    let reply = h
        .call("PUT", &elsewhere, &[("content-type", "text/calendar; charset=utf-8")], simple("named-2", "Named").into_bytes(), true)
        .await;
    assert_eq!(reply.status, 404);
    assert!(h.ops().is_empty());
    assert_eq!(h.put_ics("named-1.ics", &simple("named-1", "Named"), &[]).await.status, 201);
}

#[tokio::test]
async fn ctag_polling_client_sees_change_and_refetches() {
    let h = Harness::start().await;
    let before = h.calendar_tags().await;
    assert_eq!(before.status, 207);
    let ctag_before = before.between("<CS:getctag>", "</CS:getctag>").expect("ctag");

    let etags = h
        .xml(
            "PROPFIND",
            &h.collection(),
            Some("1"),
            r#"<?xml version="1.0" encoding="utf-8"?><D:propfind xmlns:D="DAV:"><D:prop><D:getetag/></D:prop></D:propfind>"#,
        )
        .await;
    assert!(etags.response_for(&h.object("web-1.ics")).unwrap().contains("getetag"));

    assert_eq!(h.put_ics("tb-1.ics", &simple("tb-1", "Call"), &[]).await.status, 201);

    let after = h.calendar_tags().await;
    let ctag_after = after.between("<CS:getctag>", "</CS:getctag>").expect("ctag");
    assert_ne!(ctag_before, ctag_after);

    let fetched = h
        .xml("REPORT", &h.collection(), Some("1"), &multiget(&[h.object("tb-1.ics")]))
        .await;
    assert_eq!(fetched.status, 207);
    assert!(fetched.body.contains("UID:tb-1"));
}

#[tokio::test]
async fn davx5_incremental_sync_reports_changes_and_removals() {
    let h = Harness::start().await;
    let initial = h.sync("").await;
    assert_eq!(initial.status, 207);
    assert!(initial.response_for(&h.object("web-1.ics")).is_some());
    assert!(initial.response_for(&h.object("web-2.ics")).is_some());
    let token = initial.between("<D:sync-token>", "</D:sync-token>").expect("token");

    assert_eq!(h.put_ics("dx-1.ics", &simple("dx-1", "Gym"), &[]).await.status, 201);
    assert_eq!(h.delete("web-2.ics", &[]).await.status, 204);

    let delta = h.sync(&token).await;
    assert_eq!(delta.status, 207);
    let added = delta.response_for(&h.object("dx-1.ics")).expect("added");
    assert!(added.contains("getetag"));
    let removed = delta.response_for(&h.object("web-2.ics")).expect("removed");
    assert!(removed.contains("HTTP/1.1 404 Not Found"));
    assert!(delta.response_for(&h.object("web-1.ics")).is_none());
    let next = delta.between("<D:sync-token>", "</D:sync-token>").expect("next token");
    assert_ne!(next, token);

    let quiet = h.sync(&next).await;
    assert_eq!(quiet.status, 207);
    assert!(quiet.response_for(&h.object("dx-1.ics")).is_none());
}

#[tokio::test]
async fn evolution_time_range_query_then_get() {
    let h = Harness::start().await;
    let query = r#"<?xml version="1.0" encoding="utf-8"?><C:calendar-query xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav"><D:prop><D:getetag/></D:prop><C:filter><C:comp-filter name="VCALENDAR"><C:comp-filter name="VEVENT"><C:time-range start="20261130T000000Z" end="20261202T000000Z"/></C:comp-filter></C:comp-filter></C:filter></C:calendar-query>"#;
    let found = h.xml("REPORT", &h.collection(), Some("1"), query).await;
    assert_eq!(found.status, 207);
    assert!(found.response_for(&h.object("web-1.ics")).is_some());
    assert!(found.response_for(&h.object("web-2.ics")).is_none());

    let shallow = h.xml("REPORT", &h.collection(), Some("0"), query).await;
    assert_eq!(shallow.status, 207);
    assert!(shallow.response_for(&h.object("web-1.ics")).is_none());

    let got = h.get("web-1.ics").await;
    assert_eq!(got.status, 200);
    assert!(got.body.contains("DTSTART:20261201T090000Z"));
}

#[tokio::test]
async fn backend_conflict_without_preconditions_retries() {
    let h = Harness::start().await;
    assert_eq!(h.get("web-1.ics").await.status, 200);
    h.backend.lock().unwrap().conflict_once = true;
    let start_version = h.version(h.web_1);
    let edit = vcalendar(&vevent("web-1", "20261201T090000Z", "20261201T100000Z", "Planning moved", ""));
    let reply = h.put_ics("web-1.ics", &edit, &[]).await;
    assert_eq!(reply.status, 204);
    let updates = h
        .ops()
        .iter()
        .filter(|(kind, id)| kind == "update" && *id == h.web_1.to_string())
        .count();
    assert_eq!(updates, 2);
    assert_eq!(h.version(h.web_1), start_version + 2);
    assert_eq!(h.stored_blob(h.web_1)["title"], json!("Planning moved"));
}

#[tokio::test]
async fn backend_conflict_with_if_match_is_a_failed_precondition() {
    let h = Harness::start().await;
    let etag = h.get("web-1.ics").await.header("etag").unwrap();
    h.backend.lock().unwrap().conflict_once = true;
    let edit = vcalendar(&vevent("web-1", "20261201T090000Z", "20261201T100000Z", "Planning moved", ""));
    let reply = h.put_ics("web-1.ics", &edit, &[("if-match", etag.as_str())]).await;
    assert_eq!(reply.status, 412);
}

#[tokio::test]
async fn stale_etags_and_create_only_writes_are_refused() {
    let h = Harness::start().await;
    let edit = vcalendar(&vevent("web-1", "20261201T090000Z", "20261201T100000Z", "Planning moved", ""));
    let stale = h.put_ics("web-1.ics", &edit, &[("if-match", "\"stale\"")]).await;
    assert_eq!(stale.status, 412);
    let exists = h.put_ics("web-1.ics", &edit, &[("if-none-match", "*")]).await;
    assert_eq!(exists.status, 412);
    let gone = h.delete("web-1.ics", &[("if-match", "\"stale\"")]).await;
    assert_eq!(gone.status, 412);
    assert!(h.ops().is_empty());

    let etag = h.get("web-1.ics").await.header("etag").unwrap();
    let fresh = h.put_ics("web-1.ics", &edit, &[("if-match", etag.as_str())]).await;
    assert_eq!(fresh.status, 204);
    let old = h.put_ics("web-1.ics", &edit, &[("if-match", etag.as_str())]).await;
    assert_eq!(old.status, 412);
}

#[tokio::test]
async fn uid_conflicts_name_the_existing_resource() {
    let h = Harness::start().await;
    let mismatch = h.put_ics("web-1.ics", &simple("someone-else", "x"), &[]).await;
    assert_eq!(mismatch.status, 403);
    assert!(mismatch.body.contains("no-uid-conflict"));
    let duplicate = h.put_ics("copy.ics", &simple("web-1", "x"), &[]).await;
    assert_eq!(duplicate.status, 403);
    assert!(duplicate
        .body
        .contains(&format!("<D:href>{}</D:href>", h.object("web-1.ics"))));
    assert!(h.ops().is_empty());
}

#[tokio::test]
async fn recurring_override_is_created_and_removed() {
    let h = Harness::start().await;
    let master = vevent(
        "series-1",
        "20261201T080000Z",
        "20261201T083000Z",
        "Standup",
        "RRULE:FREQ=WEEKLY;COUNT=5\r\n",
    );
    let moved = vevent(
        "series-1",
        "20261208T100000Z",
        "20261208T103000Z",
        "Standup moved",
        "RECURRENCE-ID:20261208T080000Z\r\n",
    );
    let both = vcalendar(&format!("{}{}", master, moved));
    assert_eq!(h.put_ics("series-1.ics", &both, &[]).await.status, 201);
    assert_eq!(h.ops().iter().filter(|(kind, _)| kind == "create").count(), 2);

    let got = h.get("series-1.ics").await;
    assert!(got.body.contains("RRULE:"));
    assert!(got.body.contains("RECURRENCE-ID"));
    assert!(got.body.contains("SUMMARY:Standup moved"));

    let query = r#"<?xml version="1.0" encoding="utf-8"?><C:calendar-query xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav"><D:prop><D:getetag/></D:prop><C:filter><C:comp-filter name="VCALENDAR"><C:comp-filter name="VEVENT"><C:time-range start="20261222T000000Z" end="20261223T000000Z"/></C:comp-filter></C:comp-filter></C:filter></C:calendar-query>"#;
    let later = h.xml("REPORT", &h.collection(), Some("1"), query).await;
    assert!(later.response_for(&h.object("series-1.ics")).is_some());

    h.clear_ops();
    let etag = got.header("etag").unwrap();
    let master_only = vcalendar(&master);
    let reply = h
        .put_ics("series-1.ics", &master_only, &[("if-match", etag.as_str())])
        .await;
    assert_eq!(reply.status, 204);
    let ops = h.ops();
    assert_eq!(ops.len(), 2);
    assert!(ops.iter().all(|(kind, _)| kind == "update"));
    let blobs: Vec<_> = ops
        .iter()
        .map(|(_, id)| h.stored_blob(Uuid::parse_str(id).unwrap()))
        .collect();
    let trashed = blobs.iter().find(|blob| blob["recurrence_id"].is_string()).unwrap();
    assert!(trashed["trashed_at"].as_str().is_some_and(|stamp| !stamp.is_empty()));
    assert_eq!(trashed["title"], json!("Standup moved"));
    let series = blobs.iter().find(|blob| !blob["recurrence_id"].is_string()).unwrap();
    assert!(series.get("trashed_at").is_none());
    assert_eq!(series["recurrence_exceptions"], json!([]));

    let after = h.get("series-1.ics").await;
    assert_eq!(after.status, 200);
    assert!(!after.body.contains("RECURRENCE-ID"));
    assert!(!after.body.contains("EXDATE"));
    assert_ne!(after.header("etag"), Some(etag));
}

#[tokio::test]
async fn delete_moves_the_event_to_trash() {
    let h = Harness::start().await;
    let etag = h.get("web-2.ics").await.header("etag").unwrap();
    let reply = h.delete("web-2.ics", &[("if-match", etag.as_str())]).await;
    assert_eq!(reply.status, 204);
    let ops = h.ops();
    assert_eq!(ops, vec![("update".to_string(), h.web_2.to_string())]);
    let blob = h.stored_blob(h.web_2);
    assert!(blob["trashed_at"].as_str().is_some_and(|stamp| !stamp.is_empty()));
    assert_eq!(blob["uid"], json!("web-2"));
    assert!(!h.backend.lock().unwrap().events[&h.web_2].row.deleted);

    assert_eq!(h.get("web-2.ics").await.status, 404);
    assert_eq!(h.delete("web-2.ics", &[]).await.status, 404);
    let listing = h
        .xml(
            "PROPFIND",
            &h.collection(),
            Some("1"),
            r#"<?xml version="1.0" encoding="utf-8"?><D:propfind xmlns:D="DAV:"><D:prop><D:getetag/></D:prop></D:propfind>"#,
        )
        .await;
    assert!(listing.response_for(&h.object("web-2.ics")).is_none());
    assert!(listing.response_for(&h.object("web-1.ics")).is_some());
}

#[tokio::test]
async fn writes_refuse_to_proceed_when_a_member_cannot_be_opened() {
    let h = Harness::start().await;
    assert_eq!(h.get("web-1.ics").await.status, 200);
    let mut readable_master = web_event("split-1", "Split", "2026-12-01T09:00:00.000Z", "2026-12-01T10:00:00.000Z");
    readable_master.insert(
        "recurrence".into(),
        json!({"frequency": "weekly", "interval": 1, "by_weekday": [2], "count": 4, "until": null, "time_zone": "UTC"}),
    );
    let mut sealed_override = web_event("split-1", "Split moved", "2026-12-08T11:00:00.000Z", "2026-12-08T12:00:00.000Z");
    sealed_override.insert("recurrence_id".into(), json!("2026-12-08T09:00:00.000Z"));
    let master_id = Uuid::new_v4();
    let override_id = Uuid::new_v4();
    let at = h.backend.lock().unwrap().now();
    let rows = vec![
        sealed_event(&ring_with(KEY), h.cal, master_id, &readable_master, &at),
        sealed_event(&ring_with(OTHER_KEY), h.cal, override_id, &sealed_override, &at),
    ];
    h.store.absorb_with(mixed_ring(), rows).await;
    let got = h.get("split-1.ics").await;
    assert_eq!(got.status, 200);
    assert!(got.body.contains("RECURRENCE-ID"));
    let etag = got.header("etag").unwrap();
    h.clear_ops();

    let master_only = vcalendar(&vevent(
        "split-1",
        "20261201T090000Z",
        "20261201T100000Z",
        "Split renamed",
        "RRULE:FREQ=WEEKLY;COUNT=4\r\n",
    ));
    let put = h
        .put_ics("split-1.ics", &master_only, &[("if-match", etag.as_str())])
        .await;
    assert_eq!(put.status, 503);
    assert!(put.header("retry-after").is_some());
    assert!(h.ops().is_empty());

    let unconditional = h.put_ics("split-1.ics", &master_only, &[]).await;
    assert_eq!(unconditional.status, 503);
    assert!(h.ops().is_empty());

    let removed = h.delete("split-1.ics", &[("if-match", etag.as_str())]).await;
    assert_eq!(removed.status, 503);
    assert!(h.ops().is_empty());

    let still = h.get("split-1.ics").await;
    assert_eq!(still.status, 200);
    assert_eq!(still.header("etag"), Some(etag));
}

#[tokio::test]
async fn delete_of_an_oversized_series_changes_nothing() {
    let h = Harness::start().await;
    let mut master = web_event("huge-1", "Daily", "2026-12-01T09:00:00.000Z", "2026-12-01T09:30:00.000Z");
    master.insert(
        "recurrence".into(),
        json!({"frequency": "daily", "interval": 1, "by_weekday": [], "count": 80, "until": null, "time_zone": "UTC"}),
    );
    h.seed(&master);
    let first = DateTime::parse_from_rfc3339("2026-12-02T09:00:00Z").unwrap().with_timezone(&Utc);
    for day in 0..50 {
        let at = first + chrono::Duration::days(day);
        let mut moved = web_event(
            "huge-1",
            "Daily moved",
            &(at + chrono::Duration::hours(1)).to_rfc3339_opts(SecondsFormat::Millis, true),
            &(at + chrono::Duration::minutes(90)).to_rfc3339_opts(SecondsFormat::Millis, true),
        );
        moved.insert("recurrence_id".into(), json!(at.to_rfc3339_opts(SecondsFormat::Millis, true)));
        h.seed(&moved);
    }
    h.store.mark_stale().await;
    assert_eq!(h.get("huge-1.ics").await.status, 200);
    h.clear_ops();
    let reply = h.delete("huge-1.ics", &[]).await;
    assert_eq!(reply.status, 403);
    assert!(h.ops().is_empty());
    assert_eq!(h.get("huge-1.ics").await.status, 200);
    let rows = h.rows_for("huge-1");
    assert_eq!(rows.len(), 51);
    assert!(rows.iter().all(|(_, blob)| blob.get("trashed_at").is_none()));
}

#[tokio::test]
async fn overrides_match_by_instant_not_by_spelling() {
    let h = Harness::start().await;
    assert_eq!(h.put_ics("series-9.ics", &series_with_override(), &[]).await.status, 201);
    let (override_id, mut stored) = h
        .rows_for("series-9")
        .into_iter()
        .find(|(_, blob)| blob["recurrence_id"].is_string())
        .unwrap();
    stored["recurrence_id"] = json!("2026-12-08T08:00:00Z");
    h.reseal(override_id, &as_map(stored));
    h.store.mark_stale().await;
    let got = h.get("series-9.ics").await;
    assert_eq!(got.status, 200);
    let etag = got.header("etag").unwrap();
    h.clear_ops();

    let edited = series_with_override().replace("SUMMARY:Standup moved", "SUMMARY:Standup moved again");
    let reply = h.put_ics("series-9.ics", &edited, &[("if-match", etag.as_str())]).await;
    assert_eq!(reply.status, 204);
    assert_eq!(h.ops(), vec![("update".to_string(), override_id.to_string())]);
    let after = h.stored_blob(override_id);
    assert_eq!(after["recurrence_id"], json!("2026-12-08T08:00:00Z"));
    assert_eq!(after["title"], json!("Standup moved again"));
    assert!(after.get("trashed_at").is_none());
    assert_eq!(h.rows_for("series-9").len(), 2);

    let body = h.get("series-9.ics").await.body;
    assert_eq!(body.matches("RECURRENCE-ID").count(), 1);
    assert!(body.contains("SUMMARY:Standup moved again"));
}

#[tokio::test]
async fn dropping_an_override_trashes_hidden_copies_too() {
    let h = Harness::start().await;
    assert_eq!(h.put_ics("series-9.ics", &series_with_override(), &[]).await.status, 201);
    let (_, mut copy) = h
        .rows_for("series-9")
        .into_iter()
        .find(|(_, blob)| blob["recurrence_id"].is_string())
        .unwrap();
    copy["title"] = json!("Stale copy");
    let copy_id = h.seed(&as_map(copy));
    h.store.mark_stale().await;
    let got = h.get("series-9.ics").await;
    assert_eq!(got.status, 200);
    assert_eq!(got.body.matches("RECURRENCE-ID").count(), 1);
    let etag = got.header("etag").unwrap();
    h.clear_ops();

    let master_only = vcalendar(&vevent(
        "series-9",
        "20261201T080000Z",
        "20261201T083000Z",
        "Standup",
        "RRULE:FREQ=WEEKLY;COUNT=5\r\n",
    ));
    let reply = h.put_ics("series-9.ics", &master_only, &[("if-match", etag.as_str())]).await;
    assert_eq!(reply.status, 204);
    let ops = h.ops();
    assert_eq!(ops.len(), 3);
    assert!(ops.iter().all(|(kind, _)| kind == "update"));
    assert!(ops.iter().any(|(_, id)| *id == copy_id.to_string()));
    let rows = h.rows_for("series-9");
    assert_eq!(rows.len(), 3);
    for (_, blob) in rows {
        if blob["recurrence_id"].is_string() {
            assert!(blob["trashed_at"].as_str().is_some_and(|stamp| !stamp.is_empty()));
        } else {
            assert!(blob.get("trashed_at").is_none());
            assert_eq!(blob["recurrence_exceptions"], json!([]));
        }
    }
    let after = h.get("series-9.ics").await;
    assert_eq!(after.status, 200);
    assert!(!after.body.contains("RECURRENCE-ID"));
    assert!(!after.body.contains("EXDATE"));
    assert!(!after.body.contains("Stale copy"));
}

#[tokio::test]
async fn delete_trashes_every_row_of_a_series_in_one_batch() {
    let h = Harness::start().await;
    assert_eq!(h.put_ics("series-9.ics", &series_with_override(), &[]).await.status, 201);
    let (_, copy) = h
        .rows_for("series-9")
        .into_iter()
        .find(|(_, blob)| blob["recurrence_id"].is_string())
        .unwrap();
    h.seed(&as_map(copy));
    h.store.mark_stale().await;
    assert_eq!(h.get("series-9.ics").await.status, 200);
    h.clear_ops();
    let batches_before = h.calls().iter().filter(|call| call.as_str() == "batch").count();
    let reply = h.delete("series-9.ics", &[]).await;
    assert_eq!(reply.status, 204);
    let ops = h.ops();
    assert_eq!(ops.len(), 3);
    assert!(ops.iter().all(|(kind, _)| kind == "update"));
    let batches_after = h.calls().iter().filter(|call| call.as_str() == "batch").count();
    assert_eq!(batches_after - batches_before, 1);
    let rows = h.rows_for("series-9");
    assert_eq!(rows.len(), 3);
    assert!(rows
        .iter()
        .all(|(_, blob)| blob["trashed_at"].as_str().is_some_and(|stamp| !stamp.is_empty())));
    assert_eq!(h.get("series-9.ics").await.status, 404);
}

async fn seed_unrenderable(h: &Harness) {
    let mut readable_master = web_event("split-1", "Split", "2026-12-01T09:00:00.000Z", "2026-12-01T10:00:00.000Z");
    readable_master.insert(
        "recurrence".into(),
        json!({"frequency": "weekly", "interval": 1, "by_weekday": [2], "count": 4, "until": null, "time_zone": "UTC"}),
    );
    let mut sealed_override = web_event("split-1", "Split moved", "2026-12-08T11:00:00.000Z", "2026-12-08T12:00:00.000Z");
    sealed_override.insert("recurrence_id".into(), json!("2026-12-08T09:00:00.000Z"));
    let at = h.backend.lock().unwrap().now();
    let rows = vec![
        sealed_event(&ring_with(KEY), h.cal, Uuid::new_v4(), &readable_master, &at),
        sealed_event(&ring_with(OTHER_KEY), h.cal, Uuid::new_v4(), &sealed_override, &at),
    ];
    h.store.absorb_with(mixed_ring(), rows).await;
    h.store.forget_renders().await;
}

#[tokio::test]
async fn an_unrenderable_member_is_reported_as_an_error_not_a_removal() {
    let h = Harness::start().await;
    assert_eq!(h.get("web-1.ics").await.status, 200);
    seed_unrenderable(&h).await;
    let split = h.object("split-1.ics");
    let readable = h.object("web-1.ics");

    let sync = h
        .xml(
            "REPORT",
            &h.collection(),
            Some("1"),
            r#"<?xml version="1.0" encoding="utf-8"?><D:sync-collection xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav"><D:sync-token/><D:sync-level>1</D:sync-level><D:prop><D:getetag/><C:calendar-data/></D:prop></D:sync-collection>"#,
        )
        .await;
    assert_eq!(sync.status, 207);
    let block = sync.response_for(&split).unwrap();
    assert!(block.contains("HTTP/1.1 500 Internal Server Error"));
    assert!(block.contains("<D:getetag/>"));
    assert!(!block.contains("HTTP/1.1 404 Not Found"));
    assert!(!block.contains("Split"));
    assert!(!block.contains("BEGIN:VCALENDAR"));
    let good = sync.response_for(&readable).unwrap();
    assert!(good.contains("BEGIN:VCALENDAR"));
    assert!(good.contains("HTTP/1.1 200 OK"));

    let fetched = h.xml("REPORT", &h.collection(), Some("1"), &multiget(&[split.clone(), readable.clone()])).await;
    assert_eq!(fetched.status, 207);
    assert!(fetched.response_for(&split).unwrap().contains("HTTP/1.1 500 Internal Server Error"));
    assert!(fetched.response_for(&readable).unwrap().contains("BEGIN:VCALENDAR"));

    let query = h
        .xml(
            "REPORT",
            &h.collection(),
            Some("1"),
            r#"<?xml version="1.0" encoding="utf-8"?><C:calendar-query xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav"><D:prop><C:calendar-data/></D:prop><C:filter><C:comp-filter name="VCALENDAR"><C:comp-filter name="VEVENT"/></C:comp-filter></C:filter></C:calendar-query>"#,
        )
        .await;
    assert_eq!(query.status, 207);
    let block = query.response_for(&split).unwrap();
    assert!(block.contains("HTTP/1.1 500 Internal Server Error"));
    assert!(query.response_for(&readable).unwrap().contains("BEGIN:VCALENDAR"));

    let got = h.get("split-1.ics").await;
    assert_eq!(got.status, 503);
    assert!(got.header("retry-after").is_some());
    assert!(!got.body.contains("Split"));

    let one = h
        .xml(
            "PROPFIND",
            &split,
            Some("0"),
            r#"<?xml version="1.0" encoding="utf-8"?><D:propfind xmlns:D="DAV:"><D:prop><D:getetag/><D:getcontentlength/></D:prop></D:propfind>"#,
        )
        .await;
    assert_eq!(one.status, 207);
    assert!(one.body.contains("HTTP/1.1 500 Internal Server Error"));

    assert_eq!(h.get("missing-1.ics").await.status, 404);
    let gone = h
        .xml(
            "PROPFIND",
            &h.object("missing-1.ics"),
            Some("0"),
            r#"<?xml version="1.0" encoding="utf-8"?><D:propfind xmlns:D="DAV:"><D:prop><D:getetag/></D:prop></D:propfind>"#,
        )
        .await;
    assert_eq!(gone.status, 404);
    assert!(h.ops().is_empty() || h.ops().iter().all(|(kind, _)| kind != "delete"));
}

fn limited_sync(token: &str, limit: usize) -> String {
    format!(
        r#"<?xml version="1.0" encoding="utf-8"?><D:sync-collection xmlns:D="DAV:"><D:sync-token>{}</D:sync-token><D:sync-level>1</D:sync-level><D:limit><D:nresults>{}</D:nresults></D:limit><D:prop><D:getetag/></D:prop></D:sync-collection>"#,
        token, limit
    )
}

fn listed_objects(reply: &Reply, h: &Harness) -> Vec<String> {
    let prefix = format!("<D:href>{}", h.object(""));
    reply
        .body
        .split("<D:response>")
        .skip(1)
        .filter_map(|chunk| {
            let start = chunk.find(&prefix)? + prefix.len();
            let end = chunk[start..].find("</D:href>")? + start;
            Some(chunk[start..end].to_string())
        })
        .filter(|name| !name.is_empty())
        .collect()
}

#[tokio::test]
async fn a_large_first_sync_is_paged_instead_of_refused() {
    let h = Harness::start().await;
    for n in 0..7 {
        let name = format!("page-{n}");
        assert_eq!(h.put_ics(&format!("{name}.ics"), &simple(&name, "Page"), &[]).await.status, 201);
    }
    let everything = h.sync("").await;
    assert_eq!(everything.status, 207);
    let mut all = listed_objects(&everything, &h);
    all.sort();
    assert_eq!(all.len(), 9);
    assert!(everything.response_for(&h.collection()).is_none());
    assert!(!everything.body.contains("HTTP/1.1 507"));

    let mut seen: Vec<String> = Vec::new();
    let mut token = String::new();
    let mut rounds = 0;
    loop {
        let page = h.xml("REPORT", &h.collection(), Some("1"), &limited_sync(&token, 3)).await;
        assert_eq!(page.status, 207);
        let names = listed_objects(&page, &h);
        assert!(names.len() <= 3);
        assert!(names.iter().all(|name| !seen.contains(name)));
        seen.extend(names);
        token = page.between("<D:sync-token>", "</D:sync-token>").unwrap();
        let more = page
            .response_for(&h.collection())
            .is_some_and(|block| block.contains("HTTP/1.1 507 Insufficient Storage"));
        if !more {
            break;
        }
        rounds += 1;
        assert!(rounds < 10);
    }
    assert!(rounds >= 2);
    seen.sort();
    assert_eq!(seen, all);

    assert_eq!(h.put_ics("page-late.ics", &simple("page-late", "Late"), &[]).await.status, 201);
    let delta = h.xml("REPORT", &h.collection(), Some("1"), &limited_sync(&token, 3)).await;
    assert_eq!(delta.status, 207);
    assert_eq!(listed_objects(&delta, &h), vec!["page-late.ics".to_string()]);

    let zero = h.xml("REPORT", &h.collection(), Some("1"), &limited_sync("", 0)).await;
    assert_eq!(zero.status, 400);
    let huge = h.xml("REPORT", &h.collection(), Some("1"), &limited_sync("", 999_999_999)).await;
    assert_eq!(huge.status, 207);
    assert_eq!(listed_objects(&huge, &h).len(), 10);
}

#[tokio::test]
async fn query_matching_runs_off_the_request_thread_and_covers_every_group() {
    let h = Harness::start().await;
    let total = MATCH_CHUNK_GROUPS * 2 + 5;
    for n in 0..total {
        let name = format!("bulk-{n}");
        let title = if n % 2 == 0 { "Even" } else { "Odd" };
        assert_eq!(h.put_ics(&format!("{name}.ics"), &simple(&name, title), &[]).await.status, 201);
    }
    seed_unrenderable(&h).await;
    let ring = h.store.ready().await.unwrap();
    let caller = std::thread::current().id();
    let threads = Arc::new(StdMutex::new(std::collections::HashSet::new()));
    let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let seen_threads = threads.clone();
    let seen_calls = calls.clone();
    let hits = h
        .store
        .matching(&ring, h.cal, |_| true, move |blobs: &[&BlobMap]| {
            seen_threads.lock().unwrap().insert(std::thread::current().id());
            seen_calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            blobs.iter().any(|blob| blob.get("title") == Some(&json!("Even")))
        })
        .await
        .unwrap();
    assert!(!threads.lock().unwrap().contains(&caller));
    assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), total + 2);
    let names: Vec<&str> = hits.iter().map(|(name, _)| name.as_str()).collect();
    assert_eq!(names.iter().filter(|name| name.starts_with("bulk-")).count(), total.div_ceil(2));
    assert!(names.contains(&"split-1.ics"));
    assert!(!names.contains(&"web-1.ics"));

    let none = h.store.matching(&ring, h.cal, |_| false, |_: &[&BlobMap]| true).await.unwrap();
    assert!(none.is_empty());
    let unknown = h.store.matching(&ring, Uuid::new_v4(), |_| true, |_: &[&BlobMap]| true).await.unwrap();
    assert!(unknown.is_empty());
}

#[tokio::test]
async fn web_side_changes_reach_clients_after_refresh() {
    let h = Harness::start().await;
    assert_eq!(h.get("web-1.ics").await.status, 200);
    {
        let ring = ring_with(KEY);
        let mut backend = h.backend.lock().unwrap();
        let id = Uuid::new_v4();
        let at = backend.tick();
        let clock = backend.clock;
        let blob = web_event("web-3", "Lunch", "2026-12-04T12:00:00.000Z", "2026-12-04T13:00:00.000Z");
        let row = sealed_event(&ring, h.cal, id, &blob, &at);
        backend.events.insert(id, StoredEvent { row, changed_at: clock });
    }
    h.store.mark_stale().await;
    let got = h.get("web-3.ics").await;
    assert_eq!(got.status, 200);
    assert!(got.body.contains("SUMMARY:Lunch"));
    assert!(h.calls().iter().any(|call| call == "delta"));
}

#[tokio::test]
async fn sync_tokens_survive_a_full_resync() {
    let h = Harness::start().await;
    let forged = h.sync("https://aster.invalid/ns/sync/forged-1").await;
    assert_eq!(forged.status, 403);
    assert!(forged.body.contains("valid-sync-token"));
    let foreign = h.sync("http://example.com/sync/1").await;
    assert_eq!(foreign.status, 403);

    let first = h.sync("").await;
    let token = first.between("<D:sync-token>", "</D:sync-token>").unwrap();
    h.backend.lock().unwrap().expire_delta = true;
    h.store.mark_stale().await;
    let tags = h.calendar_tags().await;
    assert_eq!(tags.status, 207);
    let calls = h.calls();
    let expired_at = calls.iter().position(|call| call == "delta expired").expect("delta refused");
    assert!(calls[expired_at..].iter().any(|call| call == "full"));
    let rebuilt = tags.between("<D:sync-token>", "</D:sync-token>").unwrap();
    assert_eq!(rebuilt, token);

    let old = h.sync(&token).await;
    assert_eq!(old.status, 207);
    assert_eq!(old.between("<D:sync-token>", "</D:sync-token>").unwrap(), token);
}

fn wide_series(uid: &str, attendees: usize) -> String {
    let mut events = String::new();
    for k in 0..50 {
        events.push_str(&format!("BEGIN:VEVENT
UID:{uid}
DTSTAMP:20260101T000000Z
"));
        if k == 0 {
            events.push_str("DTSTART:20260105T100000Z
DTEND:20260105T110000Z
RRULE:FREQ=DAILY
");
        } else {
            events.push_str(&format!(
                "RECURRENCE-ID:2026{:02}{:02}T100000Z
DTSTART:2026{:02}{:02}T120000Z
",
                1 + k / 25,
                1 + k % 25,
                1 + k / 25,
                1 + k % 25
            ));
        }
        for a in 0..attendees {
            events.push_str(&format!("ATTENDEE:mailto:a{a}@x.io
"));
        }
        events.push_str("END:VEVENT
");
    }
    vcalendar(&events)
}

#[tokio::test]
async fn put_that_cannot_be_served_is_refused() {
    let h = Harness::start().await;
    let wide = h.put_ics("wide-1.ics", &wide_series("wide-1", 190), &[]).await;
    assert_eq!(wide.status, 403);
    assert!(wide.body.contains("max-resource-size"));
    assert!(h.ops().is_empty());
    assert_eq!(h.get("wide-1.ics").await.status, 404);

    let fits = h.put_ics("wide-2.ics", &wide_series("wide-2", 150), &[]).await;
    assert_eq!(fits.status, 201);
    let got = h.get("wide-2.ics").await;
    assert_eq!(got.status, 200);
    assert_eq!(got.body.matches("BEGIN:VEVENT").count(), 50);
    let again = h.put_ics("wide-2.ics", &got.body, &[]).await;
    assert!(again.status == 204 || again.status == 201, "status {}", again.status);
}

#[tokio::test]
async fn oversize_and_malformed_bodies_are_refused() {
    let h = Harness::start().await;
    let filler = "a".repeat(600_000);
    let huge = vcalendar(&vevent(
        "big-1",
        "20261203T090000Z",
        "20261203T100000Z",
        "Big",
        &format!("DESCRIPTION:{}\r\n", filler),
    ));
    let big = h.put_ics("big-1.ics", &huge, &[]).await;
    assert_eq!(big.status, 403);
    assert!(big.body.contains("max-resource-size"));

    let latin = h
        .call(
            "PUT",
            &h.object("latin-1.ics"),
            &[("content-type", "text/calendar; charset=iso-8859-1")],
            huge.clone().into_bytes(),
            true,
        )
        .await;
    assert_eq!(latin.status, 415);

    let truncated = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nUID:cut-1\r\n";
    let cut = h.put_ics("cut-1.ics", truncated, &[]).await;
    assert_eq!(cut.status, 403);
    assert!(cut.body.contains("valid-calendar"));

    let binary = h
        .call(
            "PUT",
            &h.object("bin-1.ics"),
            &[("content-type", "text/calendar")],
            vec![0xff, 0xfe, 0x00, 0x42, 0x45, 0x47],
            true,
        )
        .await;
    assert_eq!(binary.status, 403);

    let two = vcalendar(&format!(
        "{}{}",
        vevent("a-1", "20261203T090000Z", "20261203T100000Z", "a", ""),
        vevent("b-1", "20261203T090000Z", "20261203T100000Z", "b", "")
    ));
    assert_eq!(h.put_ics("two.ics", &two, &[]).await.status, 403);

    let entity = r#"<?xml version="1.0"?><!DOCTYPE D [<!ENTITY x "y">]><D:propfind xmlns:D="DAV:"><D:prop><D:getetag/></D:prop></D:propfind>"#;
    assert_eq!(h.xml("PROPFIND", &h.collection(), Some("1"), entity).await.status, 400);
    let laughs = r#"<?xml version="1.0"?><!DOCTYPE lolz [<!ENTITY lol "lol"><!ENTITY lol2 "&lol;&lol;&lol;&lol;">]><C:calendar-multiget xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav"><D:prop><D:getetag/></D:prop><D:href>&lol2;</D:href></C:calendar-multiget>"#;
    assert_eq!(h.xml("REPORT", &h.collection(), Some("1"), laughs).await.status, 400);
    let deep = format!(
        r#"<?xml version="1.0"?><D:propfind xmlns:D="DAV:">{}{}</D:propfind>"#,
        "<D:x>".repeat(5_000),
        "</D:x>".repeat(5_000)
    );
    assert_eq!(h.xml("PROPFIND", &h.collection(), Some("1"), &deep).await.status, 400);
    assert_eq!(h.xml("REPORT", &h.collection(), Some("1"), "<not xml").await.status, 400);
    assert!(h.ops().is_empty());
}

#[tokio::test]
async fn backend_faults_map_to_client_statuses() {
    let h = Harness::start().await;
    h.backend.lock().unwrap().batch_fault = Some((StatusCode::TOO_MANY_REQUESTS, Some(7), json!({"error": "slow down"})));
    let busy = h.put_ics("busy-1.ics", &simple("busy-1", "x"), &[]).await;
    assert_eq!(busy.status, 503);
    assert_eq!(busy.header("retry-after").as_deref(), Some("7"));

    h.backend.lock().unwrap().batch_fault = Some((
        StatusCode::BAD_REQUEST,
        None,
        json!({"error": "quota", "code": "EVENT_QUOTA_EXCEEDED"}),
    ));
    let full = h.put_ics("full-1.ics", &simple("full-1", "x"), &[]).await;
    assert_eq!(full.status, 507);

    let ok = h.put_ics("ok-1.ics", &simple("ok-1", "x"), &[]).await;
    assert_eq!(ok.status, 201);
}

#[tokio::test]
async fn unsupported_requests_are_refused() {
    let h = Harness::start().await;
    let expand = r#"<?xml version="1.0" encoding="utf-8"?><C:calendar-multiget xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav"><D:prop><C:calendar-data><C:expand start="20261201T000000Z" end="20270101T000000Z"/></C:calendar-data></D:prop><D:href>/x</D:href></C:calendar-multiget>"#;
    let expanded = h.xml("REPORT", &h.collection(), Some("1"), expand).await;
    assert_eq!(expanded.status, 403);
    assert!(expanded.body.contains("C:supported-calendar-data"));

    let todo = vcalendar("BEGIN:VTODO\r\nUID:todo-1\r\nDTSTAMP:20261101T000000Z\r\nSUMMARY:Chores\r\nEND:VTODO\r\n");
    let task = h.put_ics("todo-1.ics", &todo, &[]).await;
    assert_eq!(task.status, 403);
    assert!(task.body.contains("supported-calendar-component"));

    let hourly = vcalendar(&vevent(
        "hourly-1",
        "20261203T090000Z",
        "20261203T091000Z",
        "Ping",
        "RRULE:FREQ=HOURLY\r\n",
    ));
    assert_eq!(h.put_ics("hourly-1.ics", &hourly, &[]).await.status, 403);
    let by_hour = vcalendar(&vevent(
        "byhour-1",
        "20261203T090000Z",
        "20261203T091000Z",
        "Ping",
        "RRULE:FREQ=DAILY;BYHOUR=9,17\r\n",
    ));
    assert_eq!(h.put_ics("byhour-1.ics", &by_hour, &[]).await.status, 403);

    let latin = h
        .put_ics("latin-1.ics", &simple("latin-1", "x"), &[])
        .await;
    assert_eq!(latin.status, 201);
    let wrong_charset = h
        .call(
            "PUT",
            &h.object("latin-2.ics"),
            &[("content-type", "text/calendar; charset=iso-8859-1")],
            simple("latin-2", "x").into_bytes(),
            true,
        )
        .await;
    assert_eq!(wrong_charset.status, 415);
    let wrong_type = h
        .call(
            "PUT",
            &h.object("vcard-1.ics"),
            &[("content-type", "text/vcard")],
            simple("vcard-1", "x").into_bytes(),
            true,
        )
        .await;
    assert_eq!(wrong_type.status, 415);

    let new_calendar = format!("/calendars/user/{}/", Uuid::new_v4());
    assert_eq!(h.call("MKCALENDAR", &new_calendar, &[], Vec::new(), true).await.status, 405);
    assert_eq!(h.call("DELETE", &h.collection(), &[], Vec::new(), true).await.status, 405);
    assert_eq!(h.call("PUT", &h.collection(), &[("content-type", "text/calendar")], simple("c", "x").into_bytes(), true).await.status, 405);

    let infinite = h
        .xml(
            "PROPFIND",
            &h.collection(),
            Some("infinity"),
            r#"<?xml version="1.0" encoding="utf-8"?><D:propfind xmlns:D="DAV:"><D:prop><D:getetag/></D:prop></D:propfind>"#,
        )
        .await;
    assert_eq!(infinite.status, 403);
    assert!(infinite.body.contains("propfind-finite-depth"));

    let home_report = h.xml("REPORT", "/calendars/user/", Some("1"), &multiget(&[])).await;
    assert_eq!(home_report.status, 403);
    assert!(home_report.body.contains("supported-report"));

    let elsewhere = format!("/calendars/user/{}/x.ics", Uuid::new_v4());
    let misplaced = h
        .call("PUT", &elsewhere, &[("content-type", "text/calendar")], simple("x", "x").into_bytes(), true)
        .await;
    assert_eq!(misplaced.status, 403);
    assert!(misplaced.body.contains("calendar-collection-location-ok"));

    let created: Vec<_> = h.ops().into_iter().filter(|(kind, _)| kind == "create").collect();
    assert_eq!(created.len(), 1);

    let anonymous = h.call("PROPFIND", &h.collection(), &[("depth", "0")], Vec::new(), false).await;
    assert_eq!(anonymous.status, 401);
}
