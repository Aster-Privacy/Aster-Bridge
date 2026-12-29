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
use std::sync::atomic::{AtomicU16, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use aster_bridge_core::auth::device_identity::seal_vault_envelope;
use aster_bridge_core::crypto::vault::encrypt_vault_for_test;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use serde_json::{json, Value};
use uuid::Uuid;

pub const TEST_EMAIL: &str = "tester@astermail.org";
pub const TEST_USERNAME: &str = "tester";
pub const DEVICE_CODE: &str = "WXYZ-2345";
const VAULT_PASSPHRASE: &[u8] = b"mock-vault-passphrase";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CodeStatus {
    Confirm,
    ConfirmForeignPassphrase,
    ActivationPending,
    Pending,
    Expired,
    Denied,
    Gone,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Plan {
    Allow,
    Deny,
    Fail,
    DenyAfter(usize),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SyncMode {
    Empty,
    UpgradeRequired,
}

#[derive(Clone, Debug)]
pub struct CodeRequest {
    pub body: Value,
    pub client_header: Option<String>,
    pub user_agent: Option<String>,
}

struct Inner {
    code_status: Mutex<CodeStatus>,
    plan: Mutex<Plan>,
    sync: Mutex<SyncMode>,
    login_status: AtomicU16,
    held_until: Mutex<Option<String>>,
    login_calls: AtomicUsize,
    status_calls: AtomicUsize,
    expires_in: AtomicU64,
    plan_calls: AtomicUsize,
    sync_calls: AtomicUsize,
    code_requests: Mutex<Vec<CodeRequest>>,
    sent: Mutex<Vec<Value>>,
    domains: Mutex<Vec<Value>>,
    domain_list_status: AtomicU16,
    domain_reads_status: AtomicU16,
    domain_checks_status: AtomicU16,
    domain_records_body: Mutex<Option<String>>,
    domain_checks: AtomicUsize,
    domain_check_answer: Mutex<(String, String)>,
    domain_refusal: Mutex<Value>,
    user_id: Uuid,
    device_id: Uuid,
}

#[derive(Clone)]
pub struct Mock {
    pub base: String,
    inner: Arc<Inner>,
}

impl Mock {
    pub fn start() -> Self {
        let inner = Arc::new(Inner {
            code_status: Mutex::new(CodeStatus::Confirm),
            plan: Mutex::new(Plan::Allow),
            sync: Mutex::new(SyncMode::Empty),
            login_status: AtomicU16::new(200),
            held_until: Mutex::new(None),
            login_calls: AtomicUsize::new(0),
            status_calls: AtomicUsize::new(0),
            expires_in: AtomicU64::new(600),
            plan_calls: AtomicUsize::new(0),
            sync_calls: AtomicUsize::new(0),
            code_requests: Mutex::new(Vec::new()),
            sent: Mutex::new(Vec::new()),
            domains: Mutex::new(Vec::new()),
            domain_list_status: AtomicU16::new(200),
            domain_reads_status: AtomicU16::new(200),
            domain_checks_status: AtomicU16::new(200),
            domain_records_body: Mutex::new(None),
            domain_checks: AtomicUsize::new(0),
            domain_check_answer: Mutex::new(("active".to_string(), "Domain verified".to_string())),
            domain_refusal: Mutex::new(json!({ "error": "refused" })),
            user_id: Uuid::new_v4(),
            device_id: Uuid::new_v4(),
        });
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let app = router(inner.clone());
        std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build()
                .unwrap();
            runtime.block_on(async move {
                let listener = tokio::net::TcpListener::from_std(listener).unwrap();
                let _ = axum::serve(listener, app).await;
            });
        });
        Self { base, inner }
    }

    pub fn set_code_status(&self, status: CodeStatus) {
        *self.inner.code_status.lock().unwrap() = status;
    }

    pub fn sent(&self) -> Vec<Value> {
        self.inner.sent.lock().unwrap().clone()
    }

    pub fn set_plan(&self, plan: Plan) {
        self.inner.plan_calls.store(0, Ordering::SeqCst);
        *self.inner.plan.lock().unwrap() = plan;
    }

    pub fn set_sync(&self, mode: SyncMode) {
        *self.inner.sync.lock().unwrap() = mode;
    }

    pub fn set_login_status(&self, status: u16) {
        self.inner.login_status.store(status, Ordering::SeqCst);
    }

    pub fn hold_device_until(&self, activates_at: Option<&str>) {
        *self.inner.held_until.lock().unwrap() = activates_at.map(str::to_string);
    }

    pub fn login_calls(&self) -> usize {
        self.inner.login_calls.load(Ordering::SeqCst)
    }

    pub fn status_calls(&self) -> usize {
        self.inner.status_calls.load(Ordering::SeqCst)
    }

    pub fn set_expires_in(&self, secs: u64) {
        self.inner.expires_in.store(secs, Ordering::SeqCst);
    }

    pub fn plan_calls(&self) -> usize {
        self.inner.plan_calls.load(Ordering::SeqCst)
    }

    pub fn sync_calls(&self) -> usize {
        self.inner.sync_calls.load(Ordering::SeqCst)
    }

    pub fn code_requests(&self) -> Vec<CodeRequest> {
        self.inner.code_requests.lock().unwrap().clone()
    }

    pub fn set_domains(&self, domains: Vec<Value>) {
        *self.inner.domains.lock().unwrap() = domains;
    }

    pub fn refuse_domain_list(&self, status: u16) {
        self.inner.domain_list_status.store(status, Ordering::SeqCst);
    }

    pub fn refuse_domain_checks(&self, status: u16) {
        self.inner.domain_checks_status.store(status, Ordering::SeqCst);
    }

    pub fn answer_domain_records(&self, body: impl Into<String>) {
        *self.inner.domain_records_body.lock().unwrap() = Some(body.into());
    }

    pub fn refuse_domain_reads(&self, status: u16) {
        self.inner.domain_reads_status.store(status, Ordering::SeqCst);
    }

    pub fn answer_domain_checks(&self, status: &str, message: &str) {
        *self.inner.domain_check_answer.lock().unwrap() = (status.to_string(), message.to_string());
    }

    pub fn explain_domain_refusals(&self, body: Value) {
        *self.inner.domain_refusal.lock().unwrap() = body;
    }

    pub fn domain_checks(&self) -> usize {
        self.inner.domain_checks.load(Ordering::SeqCst)
    }

    pub fn user_id(&self) -> Uuid {
        self.inner.user_id
    }
}

fn router(inner: Arc<Inner>) -> Router {
    Router::new()
        .route("/core/v1/auth/device/code", post(device_code))
        .route("/core/v1/auth/device/code/status", get(device_code_status))
        .route("/core/v1/auth/device/challenge", post(device_challenge))
        .route("/core/v1/auth/device/login", post(device_login))
        .route("/core/v1/auth/refresh", post(refresh))
        .route("/core/v1/auth/me", get(profile))
        .route("/core/v1/billing/plan", get(plan))
        .route("/bridge/v1/messages/sync", get(sync))
        .route("/bridge/v1/messages", get(list_mail))
        .route("/settings/v1/encryption", get(encryption_setting))
        .route("/bridge/v1/send", post(send_mail))
        .route("/mail/v1/drafts", get(list_drafts))
        .route("/addresses/v1/aliases", get(list_aliases))
        .route("/addresses/v1/domains", get(list_domains))
        .route("/addresses/v1/domains/:id/dns-records", get(domain_records))
        .route("/addresses/v1/domains/:id/verify", post(check_domain))
        .route("/mail/v1/labels", get(list_labels))
        .fallback(not_found)
        .with_state(inner)
}

fn header(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get(name)
        .and_then(|value| value.to_str().ok())
        .map(str::to_string)
}

async fn device_code(
    State(inner): State<Arc<Inner>>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Json<Value> {
    inner.code_requests.lock().unwrap().push(CodeRequest {
        body,
        client_header: header(&headers, "x-aster-client"),
        user_agent: header(&headers, "user-agent"),
    });
    Json(json!({
        "code": DEVICE_CODE,
        "expires_in": inner.expires_in.load(Ordering::SeqCst),
    }))
}

async fn device_code_status(State(inner): State<Arc<Inner>>) -> Response {
    inner.status_calls.fetch_add(1, Ordering::SeqCst);
    let status = *inner.code_status.lock().unwrap();
    match status {
        CodeStatus::ActivationPending => Json(json!({
            "status": "activation_pending",
            "device_id": inner.device_id,
            "sealed_envelope": null,
            "code_secret_sealed": null,
            "activates_at": inner.held_until.lock().unwrap().clone(),
        }))
        .into_response(),
        CodeStatus::Pending => Json(json!({ "status": "pending" })).into_response(),
        CodeStatus::Expired => Json(json!({ "status": "expired" })).into_response(),
        CodeStatus::Denied => Json(json!({ "status": "denied" })).into_response(),
        CodeStatus::Gone => (StatusCode::GONE, Json(json!({ "error": "gone" }))).into_response(),
        CodeStatus::Confirm | CodeStatus::ConfirmForeignPassphrase => {
            let passphrase: &[u8] = if status != CodeStatus::ConfirmForeignPassphrase {
                VAULT_PASSPHRASE
            } else {
                b"passphrase-chosen-by-someone-else"
            };
            let Some(request) = inner.code_requests.lock().unwrap().last().cloned() else {
                return not_found().await;
            };
            let key = |name: &str| request.body[name].as_str().unwrap_or_default().to_string();
            let version = match request.body["envelope_versions"].as_array() {
                Some(versions) if versions.iter().any(|v| v.as_u64() == Some(2)) => 2,
                _ => 1,
            };
            match seal_vault_envelope(
                &key("ed25519_pk"),
                &key("mlkem_pk"),
                &key("x25519_pk"),
                passphrase,
                version,
            ) {
                Ok(envelope) => Json(json!({
                    "status": "confirmed",
                    "device_id": inner.device_id,
                    "sealed_envelope": envelope,
                }))
                .into_response(),
                Err(_) => StatusCode::BAD_REQUEST.into_response(),
            }
        }
    }
}

async fn device_challenge() -> Json<Value> {
    Json(json!({
        "challenge_id": Uuid::new_v4(),
        "nonce": URL_SAFE_NO_PAD.encode([1u8; 32]),
        "expires_in": 60,
    }))
}

async fn device_login(State(inner): State<Arc<Inner>>) -> Response {
    inner.login_calls.fetch_add(1, Ordering::SeqCst);
    if let Some(activates_at) = inner.held_until.lock().unwrap().clone() {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({
                "error": "This device is waiting for activation.",
                "code": "GUARD_DEVICE_PENDING",
                "details": {
                    "device_id": inner.device_id,
                    "activates_at": activates_at,
                    "change_id": null,
                },
            })),
        )
            .into_response();
    }
    let status = inner.login_status.load(Ordering::SeqCst);
    if status != 200 {
        let code = StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
        return (code, Json(json!({ "error": "device_login_failed" }))).into_response();
    }
    let vault = json!({ "identity_key": "mock-identity-key" }).to_string();
    let (encrypted_vault, vault_nonce) = encrypt_vault_for_test(vault.as_bytes(), VAULT_PASSPHRASE);
    Json(json!({
        "user_id": inner.user_id,
        "username": TEST_USERNAME,
        "email": TEST_EMAIL,
        "access_token": "mock-access-token",
        "refresh_token": "mock-refresh-token",
        "encrypted_vault": encrypted_vault,
        "vault_nonce": vault_nonce,
    }))
    .into_response()
}

async fn encryption_setting() -> Json<Value> {
    Json(json!({ "require_encryption": false }))
}

async fn refresh() -> Json<Value> {
    Json(json!({
        "access_token": "mock-access-token",
        "refresh_token": "mock-refresh-token",
    }))
}

async fn profile(State(inner): State<Arc<Inner>>) -> Json<Value> {
    Json(json!({
        "user_id": inner.user_id,
        "username": TEST_USERNAME,
        "email": TEST_EMAIL,
        "display_name": "Test User",
    }))
}

async fn plan(State(inner): State<Arc<Inner>>) -> Response {
    let call = inner.plan_calls.fetch_add(1, Ordering::SeqCst) + 1;
    let mode = *inner.plan.lock().unwrap();
    let allowed = match mode {
        Plan::Allow => true,
        Plan::Deny => false,
        Plan::DenyAfter(allowed_calls) => call <= allowed_calls,
        Plan::Fail => {
            return (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": "unavailable" })))
                .into_response()
        }
    };
    let body = if allowed {
        json!({ "plan_code": "star", "has_bridge_access": true })
    } else {
        json!({ "plan_code": "free", "has_bridge_access": false })
    };
    Json(body).into_response()
}

fn sync_response(inner: &Inner, empty: Value) -> Response {
    inner.sync_calls.fetch_add(1, Ordering::SeqCst);
    let mode = *inner.sync.lock().unwrap();
    match mode {
        SyncMode::Empty => Json(empty).into_response(),
        SyncMode::UpgradeRequired => (
            StatusCode::FORBIDDEN,
            Json(json!({
                "error": "plan_upgrade_required",
                "message": "Aster Bridge requires a Star plan or higher.",
            })),
        )
            .into_response(),
    }
}

async fn sync(State(inner): State<Arc<Inner>>) -> Response {
    sync_response(&inner, json!({ "items": [] }))
}

async fn list_mail(State(inner): State<Arc<Inner>>) -> Response {
    sync_response(
        &inner,
        json!({ "items": [], "total": 0, "has_more": false, "next_cursor": null }),
    )
}

async fn list_drafts(State(inner): State<Arc<Inner>>) -> Response {
    sync_response(&inner, json!({ "items": [], "has_more": false, "next_cursor": null }))
}

async fn list_aliases() -> Json<Value> {
    Json(json!({ "aliases": [], "total": 0, "has_more": false, "max_aliases": 0 }))
}

fn refused(inner: &Inner, status: &AtomicU16) -> Option<Response> {
    let status = status.load(Ordering::SeqCst);
    let code = StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    let body = inner.domain_refusal.lock().unwrap().clone();
    (status != 200).then(|| (code, Json(body)).into_response())
}

async fn list_domains(State(inner): State<Arc<Inner>>) -> Response {
    if let Some(response) = refused(&inner, &inner.domain_list_status) {
        return response;
    }
    let domains = inner.domains.lock().unwrap().clone();
    Json(json!({ "total": domains.len(), "max_domains": 10, "domains": domains })).into_response()
}

fn domain_name(inner: &Inner, id: &str) -> Option<String> {
    let domains = inner.domains.lock().unwrap();
    let found = domains.iter().find(|domain| domain["id"] == id)?;
    found["domain_name"].as_str().map(str::to_string)
}

fn domain_record(domain: &str, host: &str, details: Value) -> Value {
    let (zone_host, zone) = match domain.split_once('.') {
        Some((below, zone)) if zone.contains('.') && host == "@" => (below.to_string(), zone),
        Some((below, zone)) if zone.contains('.') => (format!("{host}.{below}"), zone),
        _ => (host.to_string(), domain),
    };
    let fqdn = if host == "@" { domain.to_string() } else { format!("{host}.{domain}") };
    let mut record = json!({
        "host": host,
        "zone": zone,
        "zone_host": zone_host,
        "fqdn": fqdn,
        "required": true,
    });
    for (key, value) in details.as_object().unwrap() {
        record[key] = value.clone();
    }
    record
}

async fn domain_records(State(inner): State<Arc<Inner>>, Path(id): Path<String>) -> Response {
    if let Some(response) = refused(&inner, &inner.domain_reads_status) {
        return response;
    }
    if let Some(body) = inner.domain_records_body.lock().unwrap().clone() {
        return ([("content-type", "application/json")], body).into_response();
    }
    let Some(domain) = domain_name(&inner, &id) else {
        return not_found().await;
    };
    let checked = inner.domain_checks.load(Ordering::SeqCst) > 0;
    Json(json!({
        "records": [
            domain_record(&domain, "_aster-verify", json!({
                "record_type": "TXT",
                "value": "aster-verify=placeholder",
                "purpose": "verification",
                "is_verified": true,
            })),
            domain_record(&domain, "@", json!({
                "record_type": "MX",
                "value": "mx.astermail.org",
                "purpose": "mx",
                "is_verified": checked,
                "priority": 10,
                "caveat_key": "mx_replaces_existing",
            })),
            domain_record(&domain, "@", json!({
                "record_type": "TXT",
                "value": "v=spf1 include:spf.astermail.org -all",
                "purpose": "spf",
                "is_verified": checked,
                "caveat_key": "spf_single_record_other_senders",
            })),
            domain_record(&domain, "_dmarc", json!({
                "record_type": "TXT",
                "value": "v=DMARC1; p=quarantine",
                "purpose": "dmarc",
                "is_verified": false,
                "required": false,
                "caveat_key": "a_caveat_from_the_future",
            })),
        ],
        "verification_status": {},
    }))
    .into_response()
}

async fn check_domain(State(inner): State<Arc<Inner>>, Path(id): Path<String>) -> Response {
    if domain_name(&inner, &id).is_none() {
        return not_found().await;
    }
    if let Some(response) = refused(&inner, &inner.domain_checks_status) {
        return response;
    }
    let (status, message) = inner.domain_check_answer.lock().unwrap().clone();
    inner.domain_checks.fetch_add(1, Ordering::SeqCst);
    Json(json!({
        "success": true,
        "txt_verified": true,
        "mx_verified": true,
        "spf_verified": true,
        "dkim_verified": true,
        "dmarc_configured": false,
        "status": status,
        "message": message,
    }))
    .into_response()
}

async fn send_mail(State(inner): State<Arc<Inner>>, Json(body): Json<Value>) -> Json<Value> {
    inner.sent.lock().unwrap().push(body);
    Json(json!({ "success": true }))
}

async fn list_labels() -> Json<Value> {
    Json(json!({ "labels": [], "has_more": false }))
}

async fn not_found() -> Response {
    (StatusCode::NOT_FOUND, Json(json!({ "error": "not_found" }))).into_response()
}
