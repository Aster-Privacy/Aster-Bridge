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
use reqwest::{Method, StatusCode};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::api_client::{api_error_from_parts, ApiClient};
use crate::error::BridgeError;

pub const MAX_BATCH_OPERATIONS: usize = 50;
pub const MAX_CLIENT_REF_LEN: usize = 64;
pub const EVENT_PAGE_SIZE: u32 = 500;
pub const SYNC_CURSOR_EXPIRED_CODE: &str = "SYNC_CURSOR_EXPIRED";
const MAX_ERROR_BODY_BYTES: usize = 64 * 1024;
pub const MAX_RESPONSE_BYTES: usize = 64 * 1024 * 1024;
const MAX_ERROR_CODE_LEN: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct CalendarRow {
    pub id: Uuid,
    #[serde(default)]
    pub encrypted_blob: Option<String>,
    #[serde(default)]
    pub blob_nonce: Option<String>,
    #[serde(default)]
    pub is_visible: Option<bool>,
    #[serde(default)]
    pub is_default: Option<bool>,
    #[serde(default)]
    pub created_at: Option<String>,
    pub updated_at: String,
    pub version: i64,
    #[serde(default)]
    pub deleted: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct EventRow {
    pub id: Uuid,
    pub calendar_id: Uuid,
    #[serde(default)]
    pub encrypted_blob: Option<String>,
    #[serde(default)]
    pub blob_nonce: Option<String>,
    #[serde(default)]
    pub created_at: Option<String>,
    pub updated_at: String,
    pub version: i64,
    #[serde(default)]
    pub deleted: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct CalendarPage {
    #[serde(default)]
    pub calendars: Vec<CalendarRow>,
    #[serde(default)]
    pub total: Option<i64>,
    #[serde(default)]
    pub server_time: Option<String>,
    #[serde(default)]
    pub has_more: bool,
    #[serde(default)]
    pub cursor_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct EventPage {
    #[serde(default)]
    pub events: Vec<EventRow>,
    #[serde(default)]
    pub total: Option<i64>,
    #[serde(default)]
    pub server_time: Option<String>,
    #[serde(default)]
    pub has_more: bool,
    #[serde(default)]
    pub cursor_id: Option<String>,
    #[serde(default)]
    pub next_cursor: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct MutationResult {
    pub id: Uuid,
    #[serde(default)]
    pub success: bool,
    pub updated_at: String,
    pub version: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct BatchResult {
    #[serde(default)]
    pub client_ref: Option<String>,
    pub event_id: Uuid,
    pub updated_at: String,
    pub version: i64,
}

#[derive(Debug, Deserialize)]
struct BatchResponse {
    #[serde(default)]
    results: Vec<BatchResult>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum BatchOp {
    Create {
        #[serde(skip_serializing_if = "Option::is_none")]
        client_ref: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        id: Option<Uuid>,
        calendar_id: Uuid,
        encrypted_blob: String,
        blob_nonce: String,
    },
    Update {
        event_id: Uuid,
        #[serde(skip_serializing_if = "Option::is_none")]
        calendar_id: Option<Uuid>,
        encrypted_blob: String,
        blob_nonce: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        expected_version: Option<i64>,
    },
    Delete {
        event_id: Uuid,
        #[serde(skip_serializing_if = "Option::is_none")]
        expected_version: Option<i64>,
    },
}

impl BatchOp {
    fn event_id(&self) -> Option<Uuid> {
        match self {
            BatchOp::Create { id, .. } => *id,
            BatchOp::Update { event_id, .. } | BatchOp::Delete { event_id, .. } => Some(*event_id),
        }
    }


    fn client_ref(&self) -> Option<&str> {
        match self {
            BatchOp::Create { client_ref, .. } => client_ref.as_deref(),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct EventWrite {
    pub encrypted_blob: String,
    pub blob_nonce: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub calendar_id: Option<Uuid>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expected_version: Option<i64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct EventCreate {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<Uuid>,
    pub calendar_id: Uuid,
    pub encrypted_blob: String,
    pub blob_nonce: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct CalendarWrite {
    pub encrypted_blob: String,
    pub blob_nonce: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expected_version: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncCursor {
    pub server_time: String,
    pub cursor_id: Option<String>,
}

impl SyncCursor {
    pub fn after_delta_page(server_time: Option<&str>, has_more: bool, cursor_id: Option<&str>) -> Option<Self> {
        let server_time = server_time.filter(|value| !value.is_empty())?;
        Some(Self {
            server_time: server_time.to_string(),
            cursor_id: if has_more {
                cursor_id.filter(|value| !value.is_empty()).map(str::to_string)
            } else {
                None
            },
        })
    }

    pub fn after_calendar_page(page: &CalendarPage) -> Option<Self> {
        Self::after_delta_page(page.server_time.as_deref(), page.has_more, page.cursor_id.as_deref())
    }

    pub fn after_event_page(page: &EventPage) -> Option<Self> {
        Self::after_delta_page(page.server_time.as_deref(), page.has_more, page.cursor_id.as_deref())
    }

    pub fn age_ms(&self, now_ms: i64) -> Option<i64> {
        let at = chrono::DateTime::parse_from_rfc3339(&self.server_time).ok()?;
        Some(now_ms.saturating_sub(at.timestamp_millis()))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Conflict {
    Event(Box<EventRow>),
    Calendar(Box<CalendarRow>),
    Unknown,
}

#[derive(Debug)]
pub enum CalendarApiError {
    Unavailable,
    NotFound,
    Conflict(Conflict),
    Invalid { code: Option<String> },
    TooLarge,
    Revoked,
    Retryable { retry_after: Option<u64> },
    BadResponse,
    Rejected(String),
    Status(u16),
    Bridge(BridgeError),
}

impl CalendarApiError {
    pub fn is_cursor_expired(&self) -> bool {
        matches!(self, CalendarApiError::Invalid { code: Some(code) } if code == SYNC_CURSOR_EXPIRED_CODE)
    }

    pub fn needs_rebuild(&self) -> bool {
        matches!(self, CalendarApiError::Invalid { .. })
    }

    pub fn is_retryable(&self) -> bool {
        matches!(self, CalendarApiError::Retryable { .. })
    }
}

impl std::fmt::Display for CalendarApiError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CalendarApiError::Unavailable => f.write_str("calendar service is not available"),
            CalendarApiError::NotFound => f.write_str("calendar row not found"),
            CalendarApiError::Conflict(_) => f.write_str("calendar row changed on the server"),
            CalendarApiError::Invalid { code: Some(code) } => write!(f, "calendar request rejected: {}", code),
            CalendarApiError::Invalid { code: None } => f.write_str("calendar request rejected"),
            CalendarApiError::TooLarge => f.write_str("calendar request too large"),
            CalendarApiError::Revoked => f.write_str("bridge access is not available on this plan"),
            CalendarApiError::Retryable { .. } => f.write_str("calendar service is busy"),
            CalendarApiError::BadResponse => f.write_str("calendar response could not be read"),
            CalendarApiError::Rejected(reason) => write!(f, "calendar request refused: {}", reason),
            CalendarApiError::Status(status) => write!(f, "calendar request failed with status {}", status),
            CalendarApiError::Bridge(error) => write!(f, "{}", error),
        }
    }
}

impl std::error::Error for CalendarApiError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RouteKind {
    Calendars,
    Calendar,
    Events,
    Event,
    Batch,
}

impl RouteKind {
    fn label(&self) -> &'static str {
        match self {
            RouteKind::Calendars => "calendars",
            RouteKind::Calendar => "calendar",
            RouteKind::Events => "events",
            RouteKind::Event => "event",
            RouteKind::Batch => "events_batch",
        }
    }
}

const LIMIT_REACHED_CODE: &str = "LIMIT_REACHED";

fn is_limit_reached(body: &str) -> bool {
    serde_json::from_str::<serde_json::Value>(body)
        .ok()
        .and_then(|parsed| parsed.get("error")?.as_str().map(str::to_ascii_lowercase))
        .map(|message| message.trim_end().ends_with("limit reached"))
        .unwrap_or(false)
}

fn error_code(body: &str) -> Option<String> {
    let parsed: serde_json::Value = serde_json::from_str(body).ok()?;
    let code = parsed.get("code")?.as_str()?;
    if code.is_empty()
        || code.len() > MAX_ERROR_CODE_LEN
        || !code.bytes().all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
    {
        return None;
    }
    Some(code.to_string())
}

fn parse_conflict(body: &str) -> Option<Conflict> {
    let parsed: serde_json::Value = serde_json::from_str(body).ok()?;
    if parsed.get("error")?.as_str()? != "conflict" {
        return None;
    }
    if let Some(event) = parsed.get("event") {
        return Some(
            serde_json::from_value::<EventRow>(event.clone())
                .map(|row| Conflict::Event(Box::new(row)))
                .unwrap_or(Conflict::Unknown),
        );
    }
    if let Some(calendar) = parsed.get("calendar") {
        return Some(
            serde_json::from_value::<CalendarRow>(calendar.clone())
                .map(|row| Conflict::Calendar(Box::new(row)))
                .unwrap_or(Conflict::Unknown),
        );
    }
    Some(Conflict::Unknown)
}

pub(crate) fn classify_failure(
    route: RouteKind,
    status: StatusCode,
    body: &str,
    retry_after: Option<u64>,
) -> CalendarApiError {
    if status == StatusCode::TOO_MANY_REQUESTS || status.is_server_error() {
        return CalendarApiError::Retryable { retry_after };
    }
    if status == StatusCode::NOT_FOUND {
        return if route == RouteKind::Calendars {
            CalendarApiError::Unavailable
        } else {
            CalendarApiError::NotFound
        };
    }
    if status == StatusCode::CONFLICT {
        if let Some(conflict) = parse_conflict(body) {
            return CalendarApiError::Conflict(conflict);
        }
    }
    if status == StatusCode::PAYLOAD_TOO_LARGE {
        return CalendarApiError::TooLarge;
    }
    if status == StatusCode::BAD_REQUEST || status == StatusCode::UNPROCESSABLE_ENTITY {
        if is_limit_reached(body) {
            return CalendarApiError::Invalid {
                code: Some(LIMIT_REACHED_CODE.to_string()),
            };
        }
        return CalendarApiError::Invalid { code: error_code(body) };
    }
    match api_error_from_parts(status, body, retry_after) {
        BridgeError::PlanUpgradeRequired(_) => CalendarApiError::Revoked,
        BridgeError::Api(_) => CalendarApiError::Status(status.as_u16()),
        other => CalendarApiError::Bridge(other),
    }
}

fn validate_batch(ops: &[BatchOp]) -> Result<(), CalendarApiError> {
    if ops.is_empty() {
        return Err(CalendarApiError::Rejected("empty batch".to_string()));
    }
    if ops.len() > MAX_BATCH_OPERATIONS {
        return Err(CalendarApiError::Rejected("batch too large".to_string()));
    }
    let mut refs = std::collections::HashSet::new();
    for op in ops {
        if let Some(client_ref) = op.client_ref() {
            if client_ref.is_empty() || client_ref.len() > MAX_CLIENT_REF_LEN {
                return Err(CalendarApiError::Rejected("client_ref length".to_string()));
            }
            if !refs.insert(client_ref) {
                return Err(CalendarApiError::Rejected("duplicate client_ref".to_string()));
            }
        }
    }
    Ok(())
}

async fn read_capped(mut response: reqwest::Response, cap: usize) -> Result<Option<Vec<u8>>, ()> {
    if response.content_length().is_some_and(|n| n > cap as u64) {
        return Ok(None);
    }
    let mut out = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|_| ())? {
        if out.len().saturating_add(chunk.len()) > cap {
            return Ok(None);
        }
        out.extend_from_slice(&chunk);
    }
    Ok(Some(out))
}

async fn read_prefix(mut response: reqwest::Response, cap: usize) -> Vec<u8> {
    let mut out = Vec::new();
    while out.len() < cap {
        match response.chunk().await {
            Ok(Some(chunk)) => {
                let take = chunk.len().min(cap - out.len());
                out.extend_from_slice(&chunk[..take]);
            }
            _ => break,
        }
    }
    out
}

impl ApiClient {
    async fn calendar_call<T: DeserializeOwned>(
        &self,
        route: RouteKind,
        method: Method,
        path: &str,
        access_token: &str,
        query: &[(&str, &str)],
        body: Option<&(dyn erased::JsonBody + Sync)>,
    ) -> Result<T, CalendarApiError> {
        let url = format!("{}/calendar/v1{}", self.base_url(), path);
        let mut request = self
            .http()
            .request(method.clone(), url)
            .bearer_auth(access_token);
        if !query.is_empty() {
            request = request.query(query);
        }
        if let Some(body) = body {
            let bytes = body.to_json().map_err(|_| CalendarApiError::BadResponse)?;
            request = request
                .header(reqwest::header::CONTENT_TYPE, "application/json")
                .body(bytes);
        }
        let response = match request.send().await {
            Ok(response) => response,
            Err(_) => {
                tracing::debug!(route = route.label(), method = %method, "calendar request failed to send");
                return Err(CalendarApiError::Retryable { retry_after: None });
            }
        };
        let status = response.status();
        tracing::debug!(route = route.label(), method = %method, status = status.as_u16(), "calendar request");
        if status.is_success() {
            let bytes = match read_capped(response, MAX_RESPONSE_BYTES).await {
                Ok(Some(bytes)) => bytes,
                Ok(None) => return Err(CalendarApiError::BadResponse),
                Err(()) => return Err(CalendarApiError::Retryable { retry_after: None }),
            };
            return serde_json::from_slice(&bytes).map_err(|_| CalendarApiError::BadResponse);
        }
        let retry_after = crate::guard::error::parse_retry_after_header(
            response
                .headers()
                .get(reqwest::header::RETRY_AFTER)
                .and_then(|value| value.to_str().ok()),
        );
        let bytes = read_prefix(response, MAX_ERROR_BODY_BYTES).await;
        let body = String::from_utf8_lossy(&bytes);
        Err(classify_failure(route, status, &body, retry_after))
    }

    pub async fn calendar_list_calendars(
        &self,
        access_token: &str,
        since: Option<&SyncCursor>,
    ) -> Result<CalendarPage, CalendarApiError> {
        let mut query: Vec<(&str, &str)> = Vec::new();
        if let Some(cursor) = since {
            query.push(("since", cursor.server_time.as_str()));
            if let Some(id) = cursor.cursor_id.as_deref() {
                query.push(("since_id", id));
            }
            query.push(("include_deleted", "true"));
        }
        self.calendar_call(RouteKind::Calendars, Method::GET, "/calendars", access_token, &query, None)
            .await
    }

    pub async fn calendar_list_events_page(
        &self,
        access_token: &str,
        page_cursor: Option<&str>,
    ) -> Result<EventPage, CalendarApiError> {
        let limit = EVENT_PAGE_SIZE.to_string();
        let mut query: Vec<(&str, &str)> = vec![("limit", limit.as_str())];
        if let Some(cursor) = page_cursor {
            query.push(("cursor", cursor));
        }
        self.calendar_call(RouteKind::Events, Method::GET, "/events", access_token, &query, None)
            .await
    }

    pub async fn calendar_list_events_delta(
        &self,
        access_token: &str,
        since: &SyncCursor,
    ) -> Result<EventPage, CalendarApiError> {
        let mut query: Vec<(&str, &str)> = vec![("since", since.server_time.as_str())];
        if let Some(id) = since.cursor_id.as_deref() {
            query.push(("since_id", id));
        }
        query.push(("include_deleted", "true"));
        self.calendar_call(RouteKind::Events, Method::GET, "/events", access_token, &query, None)
            .await
    }

    pub async fn calendar_get_event(
        &self,
        access_token: &str,
        event_id: Uuid,
    ) -> Result<EventRow, CalendarApiError> {
        let path = format!("/events/{}", event_id);
        self.calendar_call(RouteKind::Event, Method::GET, &path, access_token, &[], None)
            .await
    }

    pub async fn calendar_create_event(
        &self,
        access_token: &str,
        create: &EventCreate,
    ) -> Result<MutationResult, CalendarApiError> {
        self.calendar_call(RouteKind::Events, Method::POST, "/events", access_token, &[], Some(create))
            .await
    }

    pub async fn calendar_update_event(
        &self,
        access_token: &str,
        event_id: Uuid,
        write: &EventWrite,
    ) -> Result<MutationResult, CalendarApiError> {
        let path = format!("/events/{}", event_id);
        self.calendar_call(RouteKind::Event, Method::PUT, &path, access_token, &[], Some(write))
            .await
    }

    pub async fn calendar_delete_event(
        &self,
        access_token: &str,
        event_id: Uuid,
        expected_version: Option<i64>,
    ) -> Result<MutationResult, CalendarApiError> {
        let path = format!("/events/{}", event_id);
        let version = expected_version.map(|v| v.to_string());
        let query: Vec<(&str, &str)> = version
            .as_deref()
            .map(|v| vec![("expected_version", v)])
            .unwrap_or_default();
        self.calendar_call(RouteKind::Event, Method::DELETE, &path, access_token, &query, None)
            .await
    }

    pub async fn calendar_update_calendar(
        &self,
        access_token: &str,
        calendar_id: Uuid,
        write: &CalendarWrite,
    ) -> Result<MutationResult, CalendarApiError> {
        let path = format!("/calendars/{}", calendar_id);
        self.calendar_call(RouteKind::Calendar, Method::PUT, &path, access_token, &[], Some(write))
            .await
    }

    pub async fn calendar_batch_events(
        &self,
        access_token: &str,
        operations: &[BatchOp],
    ) -> Result<Vec<BatchResult>, CalendarApiError> {
        validate_batch(operations)?;
        let body = BatchBody { operations };
        let response: BatchResponse = self
            .calendar_call(RouteKind::Batch, Method::POST, "/events/batch", access_token, &[], Some(&body))
            .await?;
        if response.results.len() != operations.len() {
            return Err(CalendarApiError::BadResponse);
        }
        let mismatched = operations
            .iter()
            .zip(&response.results)
            .any(|(op, result)| op.event_id().is_some_and(|id| id != result.event_id));
        if mismatched {
            return Err(CalendarApiError::BadResponse);
        }
        Ok(response.results)
    }
}

#[derive(Serialize)]
struct BatchBody<'a> {
    operations: &'a [BatchOp],
}

mod erased {
    pub trait JsonBody {
        fn to_json(&self) -> serde_json::Result<Vec<u8>>;
    }

    impl<T: serde::Serialize> JsonBody for T {
        fn to_json(&self) -> serde_json::Result<Vec<u8>> {
            serde_json::to_vec(self)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::extract::{Path as AxumPath, Query, State};
    use axum::http::{HeaderMap, StatusCode as AxumStatus};
    use axum::response::IntoResponse;
    use axum::routing::{get, post, put};
    use axum::{Json, Router};
    use std::collections::HashMap;
    use std::sync::Arc;
    use tokio::sync::Mutex;

    #[derive(Default)]
    struct Seen {
        queries: Vec<HashMap<String, String>>,
        bodies: Vec<serde_json::Value>,
        auth: Vec<String>,
    }

    type Shared = Arc<Mutex<Seen>>;

    async fn spawn(app: Router) -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        format!("http://127.0.0.1:{}", port)
    }

    fn event_json(id: Uuid, calendar_id: Uuid, version: i64) -> serde_json::Value {
        serde_json::json!({
            "id": id,
            "calendar_id": calendar_id,
            "encrypted_blob": "AgAA",
            "blob_nonce": "AAAAAAAAAAAAAAAA",
            "created_at": "2026-11-01T00:00:00Z",
            "updated_at": "2026-11-02T00:00:00Z",
            "version": version,
            "deleted": false
        })
    }

    async fn record(seen: &Shared, headers: &HeaderMap, query: HashMap<String, String>, body: Option<serde_json::Value>) {
        let mut guard = seen.lock().await;
        guard.queries.push(query);
        if let Some(body) = body {
            guard.bodies.push(body);
        }
        guard.auth.push(
            headers
                .get("authorization")
                .and_then(|v| v.to_str().ok())
                .unwrap_or_default()
                .to_string(),
        );
    }

    fn router(seen: Shared) -> Router {
        let cal = Uuid::nil();
        Router::new()
            .route(
                "/calendar/v1/calendars",
                get(
                    |State(seen): State<Shared>, headers: HeaderMap, Query(q): Query<HashMap<String, String>>| async move {
                        let delta = q.contains_key("since");
                        let cursor_id = if delta { Some(Uuid::nil().to_string()) } else { None };
                        record(&seen, &headers, q, None).await;
                        Json(serde_json::json!({
                            "calendars": [{
                                "id": Uuid::nil(),
                                "encrypted_blob": "AgAA",
                                "blob_nonce": "AAAAAAAAAAAAAAAA",
                                "is_visible": true,
                                "is_default": true,
                                "updated_at": "2026-11-02T00:00:00Z",
                                "version": 3,
                                "deleted": false
                            }],
                            "total": 1,
                            "server_time": "2026-11-20T10:00:00+00:00",
                            "has_more": delta,
                            "cursor_id": cursor_id
                        }))
                    },
                ),
            )
            .route(
                "/calendar/v1/events",
                get(
                    move |State(seen): State<Shared>, headers: HeaderMap, Query(q): Query<HashMap<String, String>>| async move {
                        let expired = q.get("since").map(|s| s.starts_with("2000")).unwrap_or(false);
                        record(&seen, &headers, q, None).await;
                        if expired {
                            return (
                                AxumStatus::BAD_REQUEST,
                                Json(serde_json::json!({"error": "since is too old, run a full sync", "code": "SYNC_CURSOR_EXPIRED"})),
                            )
                                .into_response();
                        }
                        Json(serde_json::json!({
                            "events": [event_json(Uuid::from_u128(7), cal, 2), {
                                "id": Uuid::from_u128(8),
                                "calendar_id": cal,
                                "updated_at": "2026-11-02T00:00:00Z",
                                "version": 5,
                                "deleted": true
                            }],
                            "server_time": "2026-11-20T10:00:00+00:00",
                            "has_more": true,
                            "cursor_id": Uuid::from_u128(8).to_string(),
                            "next_cursor": Uuid::from_u128(8).to_string()
                        }))
                        .into_response()
                    },
                )
                .post(
                    |State(seen): State<Shared>, headers: HeaderMap, Json(body): Json<serde_json::Value>| async move {
                        record(&seen, &headers, HashMap::new(), Some(body)).await;
                        Json(serde_json::json!({"id": Uuid::from_u128(9), "success": true, "updated_at": "2026-11-20T10:00:00Z", "version": 1}))
                    },
                ),
            )
            .route(
                "/calendar/v1/events/batch",
                post(
                    |State(seen): State<Shared>, headers: HeaderMap, Json(body): Json<serde_json::Value>| async move {
                        let ids: Vec<serde_json::Value> = body["operations"]
                            .as_array()
                            .map(|ops| {
                                ops.iter()
                                    .enumerate()
                                    .map(|(i, op)| {
                                        op.get("event_id")
                                            .or_else(|| op.get("id"))
                                            .cloned()
                                            .unwrap_or_else(|| serde_json::json!(Uuid::from_u128(i as u128 + 100)))
                                    })
                                    .collect()
                            })
                            .unwrap_or_default();
                        record(&seen, &headers, HashMap::new(), Some(body)).await;
                        let results: Vec<_> = ids
                            .into_iter()
                            .map(|id| serde_json::json!({"event_id": id, "updated_at": "2026-11-20T10:00:00Z", "version": 1}))
                            .collect();
                        Json(serde_json::json!({"results": results}))
                    },
                ),
            )
            .route(
                "/calendar/v1/events/:id",
                put(
                    |State(seen): State<Shared>, AxumPath(id): AxumPath<Uuid>, headers: HeaderMap, Json(body): Json<serde_json::Value>| async move {
                        record(&seen, &headers, HashMap::new(), Some(body)).await;
                        if id == Uuid::from_u128(1) {
                            return (
                                AxumStatus::CONFLICT,
                                Json(serde_json::json!({"error": "conflict", "event": event_json(id, Uuid::nil(), 9)})),
                            )
                                .into_response();
                        }
                        if id == Uuid::from_u128(2) {
                            return (AxumStatus::NOT_FOUND, Json(serde_json::json!({"error": "not found"}))).into_response();
                        }
                        if id == Uuid::from_u128(3) {
                            return (AxumStatus::SERVICE_UNAVAILABLE, [("retry-after", "7")], "busy").into_response();
                        }
                        if id == Uuid::from_u128(4) {
                            return (
                                AxumStatus::FORBIDDEN,
                                Json(serde_json::json!({"error": "plan_upgrade_required", "message": "upgrade"})),
                            )
                                .into_response();
                        }
                        if id == Uuid::from_u128(5) {
                            return (AxumStatus::OK, "not json").into_response();
                        }
                        Json(serde_json::json!({"id": id, "success": true, "updated_at": "2026-11-20T10:00:00Z", "version": 4})).into_response()
                    },
                )
                .get(|AxumPath(id): AxumPath<Uuid>| async move { Json(event_json(id, Uuid::nil(), 2)) })
                .delete(
                    |State(seen): State<Shared>, headers: HeaderMap, Query(q): Query<HashMap<String, String>>, AxumPath(id): AxumPath<Uuid>| async move {
                        record(&seen, &headers, q, None).await;
                        Json(serde_json::json!({"id": id, "success": true, "updated_at": "2026-11-20T10:00:00Z", "version": 6}))
                    },
                ),
            )
            .with_state(seen)
    }

    async fn client() -> (ApiClient, Shared) {
        let seen: Shared = Arc::new(Mutex::new(Seen::default()));
        let base = spawn(router(seen.clone())).await;
        (ApiClient::new_with_base_url(&base), seen)
    }

    fn write() -> EventWrite {
        EventWrite {
            encrypted_blob: "AgAA".into(),
            blob_nonce: "AAAAAAAAAAAAAAAA".into(),
            calendar_id: None,
            expected_version: Some(3),
        }
    }

    #[tokio::test]
    async fn response_bodies_are_capped() {
        let stream = || {
            axum::body::Body::from_stream(futures_util::stream::iter(
                (0..64).map(|_| Ok::<_, std::io::Error>(vec![b'a'; 1024])),
            ))
        };
        let app = Router::new()
            .route("/stream", get(move || async move { stream() }))
            .route("/sized", get(|| async { vec![b'a'; 65_536] }));
        let base = spawn(app).await;
        let http = reqwest::Client::new();
        for path in ["/stream", "/sized"] {
            let url = format!("{base}{path}");
            let small = read_capped(http.get(&url).send().await.unwrap(), 4096).await;
            assert_eq!(small, Ok(None), "{path}");
            let whole = read_capped(http.get(&url).send().await.unwrap(), 65_536).await;
            assert_eq!(whole.map(|b| b.map(|b| b.len())), Ok(Some(65_536)), "{path}");
            let prefix = read_prefix(http.get(&url).send().await.unwrap(), 100).await;
            assert_eq!(prefix.len(), 100, "{path}");
        }
    }

    #[tokio::test]
    async fn full_and_delta_calendar_queries() {
        let (api, seen) = client().await;
        let full = api.calendar_list_calendars("tok", None).await.unwrap();
        assert_eq!(full.calendars.len(), 1);
        assert_eq!(full.calendars[0].version, 3);
        let cursor = SyncCursor::after_calendar_page(&full).unwrap();
        assert_eq!(cursor.cursor_id, None);
        let delta = api.calendar_list_calendars("tok", Some(&cursor)).await.unwrap();
        let next = SyncCursor::after_calendar_page(&delta).unwrap();
        assert_eq!(next.cursor_id, Some(Uuid::nil().to_string()));
        let guard = seen.lock().await;
        assert!(guard.queries[0].is_empty());
        assert_eq!(guard.queries[1].get("since").map(String::as_str), Some("2026-11-20T10:00:00+00:00"));
        assert_eq!(guard.queries[1].get("include_deleted").map(String::as_str), Some("true"));
        assert!(!guard.queries[1].contains_key("since_id"));
        assert!(guard.auth.iter().all(|a| a == "Bearer tok"));
    }

    #[tokio::test]
    async fn event_pages_and_tombstones() {
        let (api, seen) = client().await;
        let page = api.calendar_list_events_page("tok", None).await.unwrap();
        assert_eq!(page.events.len(), 2);
        assert!(page.events[1].deleted);
        assert!(page.events[1].encrypted_blob.is_none());
        let next = page.next_cursor.clone().unwrap();
        api.calendar_list_events_page("tok", Some(&next)).await.unwrap();
        let cursor = SyncCursor {
            server_time: "2026-11-20T10:00:00+00:00".into(),
            cursor_id: Some(Uuid::from_u128(8).to_string()),
        };
        api.calendar_list_events_delta("tok", &cursor).await.unwrap();
        let guard = seen.lock().await;
        assert_eq!(guard.queries[0].get("limit").map(String::as_str), Some("500"));
        assert!(!guard.queries[0].contains_key("cursor"));
        assert_eq!(guard.queries[1].get("cursor"), Some(&next));
        assert_eq!(guard.queries[2].get("since_id"), cursor.cursor_id.as_ref());
        assert!(!guard.queries[2].contains_key("limit"));
    }

    #[tokio::test]
    async fn coded_cursor_expiry_is_recognized() {
        let (api, _) = client().await;
        let cursor = SyncCursor {
            server_time: "2000-01-01T00:00:00Z".into(),
            cursor_id: None,
        };
        let err = api.calendar_list_events_delta("tok", &cursor).await.unwrap_err();
        assert!(err.is_cursor_expired());
        assert!(err.needs_rebuild());
    }

    #[tokio::test]
    async fn write_failures_are_classified() {
        let (api, _) = client().await;
        match api.calendar_update_event("tok", Uuid::from_u128(1), &write()).await {
            Err(CalendarApiError::Conflict(Conflict::Event(row))) => assert_eq!(row.version, 9),
            other => panic!("unexpected {:?}", other.map(|_| ())),
        }
        assert!(matches!(
            api.calendar_update_event("tok", Uuid::from_u128(2), &write()).await,
            Err(CalendarApiError::NotFound)
        ));
        assert!(matches!(
            api.calendar_update_event("tok", Uuid::from_u128(3), &write()).await,
            Err(CalendarApiError::Retryable { retry_after: Some(7) })
        ));
        assert!(matches!(
            api.calendar_update_event("tok", Uuid::from_u128(4), &write()).await,
            Err(CalendarApiError::Revoked)
        ));
        assert!(matches!(
            api.calendar_update_event("tok", Uuid::from_u128(5), &write()).await,
            Err(CalendarApiError::BadResponse)
        ));
        let ok = api.calendar_update_event("tok", Uuid::from_u128(6), &write()).await.unwrap();
        assert_eq!(ok.version, 4);
    }

    #[tokio::test]
    async fn writes_send_expected_shapes() {
        let (api, seen) = client().await;
        let create = EventCreate {
            id: Some(Uuid::from_u128(42)),
            calendar_id: Uuid::nil(),
            encrypted_blob: "AgAA".into(),
            blob_nonce: "AAAAAAAAAAAAAAAA".into(),
        };
        api.calendar_create_event("tok", &create).await.unwrap();
        api.calendar_update_event("tok", Uuid::from_u128(6), &write()).await.unwrap();
        api.calendar_delete_event("tok", Uuid::from_u128(6), Some(5)).await.unwrap();
        api.calendar_delete_event("tok", Uuid::from_u128(6), None).await.unwrap();
        let fetched = api.calendar_get_event("tok", Uuid::from_u128(6)).await.unwrap();
        assert_eq!(fetched.id, Uuid::from_u128(6));
        let guard = seen.lock().await;
        assert_eq!(guard.bodies[0]["id"], serde_json::json!(Uuid::from_u128(42)));
        assert_eq!(guard.bodies[1]["expected_version"], serde_json::json!(3));
        assert!(guard.bodies[1].get("calendar_id").is_none());
        let deletes: Vec<_> = guard.queries.iter().rev().take(2).collect();
        assert!(deletes[0].is_empty());
        assert_eq!(deletes[1].get("expected_version").map(String::as_str), Some("5"));
    }

    #[tokio::test]
    async fn batch_is_bounded_and_tagged() {
        let (api, seen) = client().await;
        let ops = vec![
            BatchOp::Create {
                client_ref: Some("a".into()),
                id: Some(Uuid::from_u128(1)),
                calendar_id: Uuid::nil(),
                encrypted_blob: "AgAA".into(),
                blob_nonce: "AAAAAAAAAAAAAAAA".into(),
            },
            BatchOp::Update {
                event_id: Uuid::from_u128(2),
                calendar_id: None,
                encrypted_blob: "AgAA".into(),
                blob_nonce: "AAAAAAAAAAAAAAAA".into(),
                expected_version: Some(1),
            },
            BatchOp::Delete {
                event_id: Uuid::from_u128(3),
                expected_version: None,
            },
        ];
        let results = api.calendar_batch_events("tok", &ops).await.unwrap();
        assert_eq!(results.len(), 3);
        {
            let guard = seen.lock().await;
            let sent = &guard.bodies[0]["operations"];
            assert_eq!(sent[0]["op"], "create");
            assert_eq!(sent[1]["op"], "update");
            assert_eq!(sent[2]["op"], "delete");
            assert!(sent[2].get("expected_version").is_none());
        }
        assert!(matches!(api.calendar_batch_events("tok", &[]).await, Err(CalendarApiError::Rejected(_))));
        let too_many: Vec<BatchOp> = (0..51)
            .map(|i| BatchOp::Delete {
                event_id: Uuid::from_u128(i),
                expected_version: None,
            })
            .collect();
        assert!(matches!(
            api.calendar_batch_events("tok", &too_many).await,
            Err(CalendarApiError::Rejected(_))
        ));
        let long_ref = vec![BatchOp::Create {
            client_ref: Some("x".repeat(65)),
            id: None,
            calendar_id: Uuid::nil(),
            encrypted_blob: "AgAA".into(),
            blob_nonce: "AAAAAAAAAAAAAAAA".into(),
        }];
        assert!(matches!(
            api.calendar_batch_events("tok", &long_ref).await,
            Err(CalendarApiError::Rejected(_))
        ));
        let dup = vec![ops[0].clone(), ops[0].clone()];
        assert!(matches!(api.calendar_batch_events("tok", &dup).await, Err(CalendarApiError::Rejected(_))));
        assert_eq!(seen.lock().await.bodies.len(), 1);
    }

    #[tokio::test]
    async fn batch_results_must_name_the_sent_events() {
        let app = Router::new().route(
            "/calendar/v1/events/batch",
            post(|| async {
                Json(serde_json::json!({"results": [
                    {"event_id": Uuid::from_u128(9), "updated_at": "2026-11-20T10:00:00Z", "version": 1}
                ]}))
            }),
        );
        let api = ApiClient::new_with_base_url(&spawn(app).await);
        let update = BatchOp::Update {
            event_id: Uuid::from_u128(2),
            calendar_id: None,
            encrypted_blob: "AgAA".into(),
            blob_nonce: "AAAAAAAAAAAAAAAA".into(),
            expected_version: Some(1),
        };
        assert!(matches!(
            api.calendar_batch_events("tok", &[update]).await,
            Err(CalendarApiError::BadResponse)
        ));
        let create = |id| BatchOp::Create {
            client_ref: None,
            id,
            calendar_id: Uuid::nil(),
            encrypted_blob: "AgAA".into(),
            blob_nonce: "AAAAAAAAAAAAAAAA".into(),
        };
        assert!(matches!(
            api.calendar_batch_events("tok", &[create(Some(Uuid::from_u128(1)))]).await,
            Err(CalendarApiError::BadResponse)
        ));
        let accepted = api.calendar_batch_events("tok", &[create(None)]).await.unwrap();
        assert_eq!(accepted[0].event_id, Uuid::from_u128(9));
        let delete = BatchOp::Delete {
            event_id: Uuid::from_u128(9),
            expected_version: None,
        };
        assert!(api.calendar_batch_events("tok", &[delete]).await.is_ok());
    }

    #[tokio::test]
    async fn missing_calendar_routes_mean_unavailable() {
        let base = spawn(Router::new()).await;
        let api = ApiClient::new_with_base_url(&base);
        assert!(matches!(
            api.calendar_list_calendars("tok", None).await,
            Err(CalendarApiError::Unavailable)
        ));
        assert!(matches!(
            api.calendar_get_event("tok", Uuid::nil()).await,
            Err(CalendarApiError::NotFound)
        ));
    }

    #[tokio::test]
    async fn unreachable_backend_is_retryable() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        let api = ApiClient::new_with_base_url(&format!("http://127.0.0.1:{}", port));
        assert!(api.calendar_list_calendars("tok", None).await.unwrap_err().is_retryable());
    }

    #[test]
    fn cursor_rules_follow_web() {
        assert_eq!(SyncCursor::after_delta_page(None, true, Some("x")), None);
        assert_eq!(SyncCursor::after_delta_page(Some(""), true, Some("x")), None);
        assert_eq!(
            SyncCursor::after_delta_page(Some("t"), false, Some("x")),
            Some(SyncCursor { server_time: "t".into(), cursor_id: None })
        );
        assert_eq!(
            SyncCursor::after_delta_page(Some("t"), true, Some("")),
            Some(SyncCursor { server_time: "t".into(), cursor_id: None })
        );
        assert_eq!(
            SyncCursor::after_delta_page(Some("t"), true, Some("x")),
            Some(SyncCursor { server_time: "t".into(), cursor_id: Some("x".into()) })
        );
        let cursor = SyncCursor {
            server_time: "2026-11-20T10:00:00+00:00".into(),
            cursor_id: None,
        };
        let at = chrono::DateTime::parse_from_rfc3339("2026-11-20T10:00:05+00:00").unwrap().timestamp_millis();
        assert_eq!(cursor.age_ms(at), Some(5000));
        assert_eq!(SyncCursor { server_time: "junk".into(), cursor_id: None }.age_ms(at), None);
    }

    #[test]
    fn failure_classification_table() {
        let c = |status: u16, body: &str| {
            classify_failure(RouteKind::Events, StatusCode::from_u16(status).unwrap(), body, None)
        };
        assert!(c(500, "").is_retryable());
        assert!(c(502, "").is_retryable());
        assert!(c(429, "").is_retryable());
        assert!(c(400, "{}").needs_rebuild());
        assert!(!c(400, "{}").is_cursor_expired());
        assert!(c(400, r#"{"code":"SYNC_CURSOR_EXPIRED"}"#).is_cursor_expired());
        assert!(!c(400, r#"{"code":"sync cursor <script>"}"#).is_cursor_expired());
        assert!(matches!(c(409, "{}"), CalendarApiError::Status(409)));
        assert!(matches!(c(409, r#"{"error":"conflict"}"#), CalendarApiError::Conflict(Conflict::Unknown)));
        assert!(matches!(
            c(409, r#"{"error":"conflict","event":{"id":"nope"}}"#),
            CalendarApiError::Conflict(Conflict::Unknown)
        ));
        assert!(matches!(c(413, ""), CalendarApiError::TooLarge));
        assert!(matches!(c(404, ""), CalendarApiError::NotFound));
        assert!(matches!(
            classify_failure(RouteKind::Calendars, StatusCode::NOT_FOUND, "", None),
            CalendarApiError::Unavailable
        ));
        assert!(matches!(
            c(403, r#"{"error":"plan_upgrade_required","message":"m"}"#),
            CalendarApiError::Revoked
        ));
        assert!(matches!(c(403, r#"{"error":"forbidden"}"#), CalendarApiError::Status(403)));
        assert!(matches!(
            c(426, r#"{"error":"update","code":"CLIENT_UPGRADE_REQUIRED"}"#),
            CalendarApiError::Bridge(BridgeError::ClientUpgradeRequired(_))
        ));
        assert!(c(418, "SUMMARY: private").to_string().ends_with("418"));
    }

    #[test]
    fn errors_never_echo_bodies() {
        let err = c_invalid();
        assert_eq!(err.to_string(), "calendar request rejected");
    }

    #[test]
    fn a_limit_message_becomes_a_fixed_code_without_the_body() {
        let err = classify_failure(
            RouteKind::Events,
            StatusCode::BAD_REQUEST,
            r#"{"error":"event limit reached","code":"VALIDATION_ERROR"}"#,
            None,
        );
        assert!(matches!(&err, CalendarApiError::Invalid { code: Some(code) } if code == "LIMIT_REACHED"));
        assert!(!err.to_string().contains("event"));
        let plain = classify_failure(RouteKind::Events, StatusCode::BAD_REQUEST, "limit reached", None);
        assert!(matches!(plain, CalendarApiError::Invalid { code: None }));
    }

    fn c_invalid() -> CalendarApiError {
        classify_failure(
            RouteKind::Events,
            StatusCode::BAD_REQUEST,
            r#"{"error":"SUMMARY: private meeting"}"#,
            None,
        )
    }
}
