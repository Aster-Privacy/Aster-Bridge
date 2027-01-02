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
use std::sync::atomic::{AtomicBool, AtomicU16, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::State;
use axum::http::{Method, StatusCode, Uri};
use axum::Json;
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use serde_json::{json, Value};

use super::activity::{self, Outcome};
use super::apps;
use super::blocks::{self, Target};
use super::changes;
use super::compose;
use super::contacts;
use super::gateway::Reply;
use super::people;
use super::policy::{Ability, Access, Action, MailContent, Mode, Recipients};
use super::reading_tests::{desk_with, session, Desk, Letter, LETTER, NOW};
use crate::api_client::ApiClient;
use crate::auth::session::{SendIdentity, SendIdentityKind};
use crate::crypto::contacts::ContactsKeys;
use crate::calendar::codec_ics::IcsCodec;
use crate::calendar::store::CalendarStore;
use crate::dav::caldav_flows_tests::{calendar_api, Shared};
use crate::dav::store::ContactsStore;
use crate::db::{CachedAttachment, ATTACHMENTS_FAILED, ATTACHMENTS_ON_DEMAND, ATTACHMENTS_PENDING};
use crate::outbox::SendRequest;
use crate::runtime::StopReason;

#[derive(Default)]
pub(super) struct Backend {
    calls: Mutex<Vec<(String, Value)>>,
    send_status: AtomicU16,
    send_refusal: Mutex<Option<Value>>,
    draft_status: AtomicU16,
    encryption_setting: Mutex<Option<Value>>,
    after_change: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    contacts: Mutex<Vec<Value>>,
    contacts_fail: AtomicBool,
    rules: Mutex<Vec<Value>>,
    aliases: Mutex<Vec<Value>>,
    blocked_senders: Mutex<Vec<Value>>,
    refusal: Mutex<Option<(u16, Value)>>,
    fails_at: Mutex<Option<(&'static str, u16)>>,
    replies_lost: AtomicBool,
    wants_copy_for: Mutex<Option<&'static str>>,
    slow: AtomicBool,
    unreachable: Mutex<String>,
    vacation: Mutex<Value>,
    plan_ended: AtomicBool,
}

const CONTACTS_KEY: [u8; 32] = [3; 32];
const STORAGE_KEY: [u8; 32] = [9; 32];

impl Backend {
    fn sent(&self) -> Vec<Value> {
        self.to("POST /bridge/v1/send")
    }

    fn to(&self, route: &str) -> Vec<Value> {
        let calls = self.calls.lock().unwrap();
        calls
            .iter()
            .filter(|(made, _)| made.ends_with(route) || made.replace("/api", "") == route)
            .map(|(_, body)| body.clone())
            .collect()
    }

    fn contacts(&self, method: &Method, path: &str, mut body: Value) -> (StatusCode, Json<Value>) {
        if self.contacts_fail.load(Ordering::SeqCst) {
            return (StatusCode::BAD_GATEWAY, Json(json!({"error": "no"})));
        }
        let mut records = self.contacts.lock().unwrap();
        let id = path.rsplit('/').next().unwrap();
        let place = records.iter().position(|record| record["id"] == id);
        match (method.as_str(), place) {
            ("GET", _) if id == "v1" => (
                StatusCode::OK,
                Json(json!({"items": *records, "has_more": false})),
            ),
            ("POST", _) => {
                let id = format!("new{}", records.len());
                body["id"] = json!(id);
                body["created_at"] = json!("2026-12-01T00:00:00Z");
                body["updated_at"] = json!("2026-12-01T00:00:00Z");
                records.push(body);
                (StatusCode::OK, Json(json!({"id": id})))
            }
            ("GET", Some(place)) => (StatusCode::OK, Json(records[place].clone())),
            ("PUT", Some(place)) => {
                for (name, value) in body.as_object().unwrap() {
                    records[place][name] = value.clone();
                }
                (StatusCode::OK, Json(json!({"success": true})))
            }
            ("DELETE", _) if id == "stuck" => (StatusCode::BAD_GATEWAY, Json(json!({"error": "no"}))),
            ("DELETE", Some(place)) => {
                records.remove(place);
                if let Some(then) = self.after_change.lock().unwrap().take() {
                    then();
                }
                (StatusCode::OK, Json(json!({"success": true})))
            }
            _ => (StatusCode::NOT_FOUND, Json(json!({"error": "not found"}))),
        }
    }

    fn blocked_senders(&self, method: &Method, query: Option<&str>, body: Value) -> (StatusCode, Json<Value>) {
        if let ("POST" | "DELETE", Some((status, body))) = (method.as_str(), self.refusal.lock().unwrap().clone()) {
            return (StatusCode::from_u16(status).unwrap(), Json(body));
        }
        let mut records = self.blocked_senders.lock().unwrap();
        match *method {
            Method::GET => (StatusCode::OK, Json(json!({"blocked_senders": *records, "total": records.len()}))),
            Method::POST => {
                records.push(body);
                if self.replies_lost.load(Ordering::SeqCst) {
                    return (StatusCode::BAD_GATEWAY, Json(json!({"error": "no"})));
                }
                (StatusCode::OK, Json(json!({"success": true})))
            }
            _ => {
                let asked = query.and_then(|query| query.strip_prefix("sender_token=")).unwrap();
                let token = percent_encoding::percent_decode_str(asked).decode_utf8().unwrap();
                let before = records.len();
                records.retain(|record| record["sender_token"] != *token);
                if let Some(then) = self.after_change.lock().unwrap().take() {
                    then();
                }
                (StatusCode::OK, Json(json!({"success": records.len() < before})))
            }
        }
    }

    fn settings(&self, method: &Method, path: &str, body: Value) -> (StatusCode, Json<Value>) {
        if let ("POST" | "PATCH" | "DELETE", Some((status, body))) =
            (method.as_str(), self.refusal.lock().unwrap().clone())
        {
            return (StatusCode::from_u16(status).unwrap(), Json(body));
        }
        if path.contains("/vacation_reply") {
            return self.away(method, body);
        }
        let (list, name) = match path.contains("/mail-rules") {
            true => (&self.rules, "rules"),
            false => (&self.aliases, "aliases"),
        };
        let mut records = list.lock().unwrap();
        let id = path.trim_end_matches('/').rsplit('/').next().unwrap();
        let place = records.iter().position(|record| record["id"] == id);
        match (method.as_str(), place) {
            ("GET", None) => (StatusCode::OK, Json(json!({name: *records, "has_more": false}))),
            ("POST", None) if id == "run-on-existing" => {
                (StatusCode::ACCEPTED, Json(json!({"run": {"id": "run1"}})))
            }
            ("POST", None) => {
                let mut record = body;
                record["id"] = json!("new-rule");
                records.push(record);
                (StatusCode::CREATED, Json(json!({"id": "new-rule", "success": true})))
            }
            ("PATCH", Some(place)) => {
                for (name, value) in body.as_object().unwrap() {
                    records[place][name] = value.clone();
                }
                if let Some(then) = self.after_change.lock().unwrap().take() {
                    then();
                }
                if self.replies_lost.load(Ordering::SeqCst) {
                    return (StatusCode::BAD_GATEWAY, Json(json!({"error": "no"})));
                }
                (StatusCode::OK, Json(records[place].clone()))
            }
            ("DELETE", Some(place)) => {
                records.remove(place);
                if self.replies_lost.load(Ordering::SeqCst) {
                    return (StatusCode::BAD_GATEWAY, Json(json!({"error": "no"})));
                }
                (StatusCode::OK, Json(json!({"status": "deleted"})))
            }
            _ => (StatusCode::NOT_FOUND, Json(json!({"error": "not found"}))),
        }
    }

    fn away(&self, method: &Method, body: Value) -> (StatusCode, Json<Value>) {
        let mut saved = self.vacation.lock().unwrap();
        match method.as_str() {
            "POST" => *saved = body,
            "PATCH" if saved.is_null() => {
                return (StatusCode::NOT_FOUND, Json(json!({"error": "not found"})));
            }
            "PATCH" => saved["is_enabled"] = body["is_enabled"].clone(),
            _ => {}
        }
        (StatusCode::OK, Json(saved.clone()))
    }
}

async fn answer(
    State(backend): State<Arc<Backend>>,
    method: Method,
    uri: Uri,
    body: String,
) -> (StatusCode, Json<Value>) {
    let path = uri.path().to_string();
    let body = serde_json::from_str(&body).unwrap_or(Value::Null);
    backend
        .calls
        .lock()
        .unwrap()
        .push((format!("{method} {path}"), body.clone()));
    if path.contains("/contacts/v1/blocked_senders") {
        return backend.blocked_senders(&method, uri.query(), body);
    }
    if path.contains("/contacts/v1") {
        return backend.contacts(&method, &path, body);
    }
    if method == Method::PATCH && backend.slow.load(Ordering::SeqCst) {
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    if path.contains("/mail/v1/mail-rules") || path.contains("/addresses/v1/aliases") || path.contains("/vacation_reply") {
        return backend.settings(&method, &path, body);
    }
    if path.ends_with("/settings/v1/encryption") {
        let saved = backend.encryption_setting.lock().unwrap().clone();
        return (StatusCode::OK, Json(saved.unwrap_or_else(|| json!({"require_encryption": false}))));
    }
    if path.ends_with("/bridge/v1/send") {
        let status = backend.send_status.load(Ordering::SeqCst);
        if status != 0 {
            let status = StatusCode::from_u16(status).unwrap();
            return (status, Json(json!({"error": "no"})));
        }
        if let Some(refusal) = backend.send_refusal.lock().unwrap().take() {
            return (StatusCode::BAD_REQUEST, Json(refusal));
        }
        if let Some(address) = backend.wants_copy_for.lock().unwrap().take() {
            if let Some(then) = backend.after_change.lock().unwrap().take() {
                then();
            }
            let error = json!({"code": "SELF_COPY_REQUIRED", "self_addresses": [address]});
            return (StatusCode::BAD_REQUEST, Json(error));
        }
        if body["to"][0].as_str() == Some(backend.unreachable.lock().unwrap().as_str()) {
            return (StatusCode::BAD_REQUEST, Json(json!({"error": "no"})));
        }
        if let Some(then) = backend.after_change.lock().unwrap().take() {
            then();
        }
        return (StatusCode::OK, Json(json!({"success": true})));
    }
    if path.ends_with("/subscriptions/proxy-unsubscribe") {
        let answer = backend.refusal.lock().unwrap().clone();
        let (status, body) = answer.unwrap_or((200, json!({"success": true, "method": "one-click"})));
        return (StatusCode::from_u16(status).unwrap(), Json(body));
    }
    if path.ends_with("/mail/v1/drafts") {
        let status = backend.draft_status.load(Ordering::SeqCst);
        if status != 0 {
            return (StatusCode::from_u16(status).unwrap(), Json(json!({"error": "no"})));
        }
        return (
            StatusCode::OK,
            Json(json!({"id": "7d4c1f0e-3f55-4a0e-9d0f-0a8a4a0f6b11", "version": 1, "success": true})),
        );
    }
    if path.contains("/mail/v1/labels") || path.contains("/mail/v1/tags/") {
        if let Some((status, body)) = backend.refusal.lock().unwrap().clone() {
            return (StatusCode::from_u16(status).unwrap(), Json(body));
        }
        return (StatusCode::OK, Json(json!({"id": "srv-folder", "success": true})));
    }
    if path.ends_with("/core/v1/billing/plan") {
        let has_access = !backend.plan_ended.load(Ordering::SeqCst);
        return (StatusCode::OK, Json(json!({"plan_code": "star", "has_bridge_access": has_access})));
    }
    if path.ends_with("/email_import/jobs") {
        let body = match method == Method::GET {
            true => json!({"jobs": []}),
            false => json!({"id": "job1"}),
        };
        return (StatusCode::OK, Json(body));
    }
    if path.contains("/email_import/jobs/") {
        return (StatusCode::OK, Json(json!({"stored_count": 0, "duplicate_count": 1, "success": true})));
    }
    if path.ends_with("/mail/v1/tags") {
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        return (StatusCode::OK, Json(json!({"id": "srv-tag", "success": true})));
    }
    if let Some((_, status)) = backend.fails_at.lock().unwrap().filter(|(end, _)| path.ends_with(end)) {
        return (StatusCode::from_u16(status).unwrap(), Json(json!({"error": "no"})));
    }
    if path.contains("/messages/") || path.contains("/drafts/") {
        if let Some(then) = backend.after_change.lock().unwrap().take() {
            then();
        }
        return (StatusCode::OK, Json(json!({"success": true})));
    }
    (StatusCode::NOT_FOUND, Json(json!({"error": "not found"})))
}

pub(super) struct Office {
    desk: Desk,
    backend: Arc<Backend>,
}

impl std::ops::Deref for Office {
    type Target = Desk;

    fn deref(&self) -> &Desk {
        &self.desk
    }
}

pub(super) async fn office() -> Office {
    office_with(None).await
}

pub(super) async fn office_with(calendars: Option<Shared>) -> Office {
    let backend = Arc::new(Backend::default());
    let mail = axum::Router::new()
        .fallback(answer)
        .with_state(backend.clone());
    let app = match calendars {
        Some(calendars) => calendar_api(calendars).merge(mail),
        None => mail,
    };
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    office_at(&base, backend)
}

pub(super) fn office_at(base: &str, backend: Arc<Backend>) -> Office {
    let mut session = session();
    session.identity_key = Some("identity-key".to_string());
    session.vault_passphrase = b"vault-pass".to_vec();
    session.data_kek = Some(zeroize::Zeroizing::new(STANDARD.encode(CONTACTS_KEY)));
    session.ratchet_recovery.storage_keys = vec![zeroize::Zeroizing::new(STORAGE_KEY)];
    session.send_identities = vec![
        identity("maya@aster.test", SendIdentityKind::Primary, "primary"),
        identity("shop@aster.test", SendIdentityKind::Alias, "alias-1"),
    ];
    let desk = desk_with(ApiClient::new_with_base_url(base), session);
    desk.db.seed_jmap_mailboxes().unwrap();
    Office { desk, backend }
}

fn identity(address: &str, kind: SendIdentityKind, id: &str) -> SendIdentity {
    SendIdentity {
        address: address.to_string(),
        auth_hash_b64: None,
        display_name: None,
        kind,
        enabled: true,
        sending_disabled: false,
        sender_id: id.to_string(),
    }
}

impl Office {
    pub(super) fn mode(&self, mode: Mode) {
        apps::set_access(&self.db, &self.app_id, &Access::new(mode)).unwrap();
    }

    pub(super) fn start(&self, tool: &str, args: Value) -> tokio::task::JoinHandle<Reply> {
        let (gateway, app_id, token) = (
            self.gateway.clone(),
            self.app_id.clone(),
            self.token.clone(),
        );
        let tool = tool.to_string();
        tokio::spawn(async move { gateway.call(&app_id, &token, &tool, args, NOW).await })
    }

    pub(super) async fn owner(&self, request: Value) -> Value {
        self.gateway
            .owner(self.dir.path(), request, NOW)
            .await
            .unwrap()
    }

    pub(super) async fn waiting(&self) -> Vec<Value> {
        self.owner(json!({"do": "waiting"})).await["waiting"]
            .as_array()
            .unwrap()
            .clone()
    }

    pub(super) async fn question(&self) -> Value {
        for _ in 0..500 {
            if let Some(first) = self.waiting().await.into_iter().next() {
                return first;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        panic!("nothing asked for approval");
    }

    pub(super) async fn reply_to_question(&self, yes: bool, always: bool) -> Value {
        let question = self.question().await;
        let id = question["id"].clone();
        let answered = self
            .owner(json!({"do": "answer", "id": id, "yes": yes, "always": always}))
            .await;
        assert_eq!(answered, json!({"answered": true}));
        question
    }

    pub(super) async fn finish(call: tokio::task::JoinHandle<Reply>) -> Reply {
        tokio::time::timeout(Duration::from_secs(20), call)
            .await
            .expect("the call never finished")
            .unwrap()
    }

    pub(super) fn folder_of(&self, id: &str) -> String {
        self.db.get_cached_message(id).unwrap().unwrap().folder
    }

    pub(super) fn wrote_to_rosa(&self) {
        self.put(Letter {
            id: "s1",
            folder: "sent",
            sender: "maya@aster.test",
            subject: "Earlier",
            body: "Hello",
            ..LETTER
        });
        self.db
            .with_conn(|conn| {
                conn.execute(
                    "UPDATE message_cache SET recipients = 'rosa@friends.test' WHERE aster_id = 's1'",
                    [],
                )
            })
            .unwrap();
    }

    pub(super) fn contact(&self, id: &str, contact: Value) {
        let sealed = ContactsKeys::from_raw(&CONTACTS_KEY).encrypt_data(&contact).unwrap();
        let mut records = self.backend.contacts.lock().unwrap();
        records.retain(|record| record["id"] != id);
        records.push(json!({
            "id": id,
            "contact_token": id,
            "encrypted_data": sealed.encrypted_data,
            "data_nonce": sealed.data_nonce,
            "integrity_hash": sealed.integrity_hash,
            "data_version": crate::crypto::contacts::CONTACT_DATA_VERSION,
            "created_at": "2026-12-01T00:00:00Z",
            "updated_at": "2026-12-01T00:00:00Z",
        }));
    }

    pub(super) fn contacts(&self) -> Vec<Value> {
        let keys = ContactsKeys::from_raw(&CONTACTS_KEY);
        let records = self.backend.contacts.lock().unwrap();
        records
            .iter()
            .map(|record| {
                let (data, nonce) = (&record["encrypted_data"], &record["data_nonce"]);
                keys.decrypt_data(data.as_str().unwrap(), nonce.as_str().unwrap())
                    .unwrap()
            })
            .collect()
    }

    pub(super) fn rule(&self, id: &str, name: &str, conditions: Value, actions: Value) {
        self.backend.rules.lock().unwrap().push(json!({
            "id": id,
            "name": name,
            "color": "#2563eb",
            "enabled": true,
            "priority": 0,
            "match_mode": "all",
            "conditions": conditions,
            "actions": actions,
            "applied_count": 0,
        }));
    }

    pub(super) fn backend_rule_expression(&self, expression: &str) {
        self.backend.rules.lock().unwrap()[0]["expression"] = json!(expression);
    }

    pub(super) fn rules(&self) -> Vec<Value> {
        self.backend.rules.lock().unwrap().clone()
    }

    pub(super) fn alias(&self, id: &str, local_part: &str, on: bool, note: Option<&str>) {
        let seal = |text: &str| crate::crypto::alias::encrypt_alias_note(&STORAGE_KEY, text).unwrap();
        let (local, local_nonce) = seal(local_part);
        let mut record = json!({
            "id": id,
            "encrypted_local_part": local,
            "local_part_nonce": local_nonce,
            "alias_address_hash": id,
            "domain": "aster.test",
            "is_enabled": on,
            "is_random": false,
        });
        if let Some((note, nonce)) = note.map(seal) {
            record["encrypted_note"] = json!(note);
            record["note_nonce"] = json!(nonce);
        }
        self.backend.aliases.lock().unwrap().push(record);
    }

    pub(super) fn blocked_sender(&self, token: &str, sender_hash: Option<&str>, is_domain: bool) {
        self.backend.blocked_senders.lock().unwrap().push(json!({
            "id": "one",
            "sender_token": token,
            "sender_hash": sender_hash,
            "is_domain": is_domain,
            "action": "spam",
        }));
    }

    pub(super) fn blocked_senders(&self) -> Vec<Value> {
        self.backend.blocked_senders.lock().unwrap().clone()
    }

    pub(super) fn spoil_the_last_note(&self) {
        let mut aliases = self.backend.aliases.lock().unwrap();
        aliases.last_mut().unwrap()["encrypted_note"] = json!(STANDARD.encode([7u8; 40]));
    }

    pub(super) fn aliases(&self) -> Vec<Value> {
        self.backend.aliases.lock().unwrap().clone()
    }

    pub(super) fn opened(&self, sealed: &Value, nonce: &Value) -> String {
        crate::crypto::alias::decrypt_display_name(
            &[zeroize::Zeroizing::new(STORAGE_KEY)],
            sealed.as_str().unwrap(),
            nonce.as_str().unwrap(),
        )
        .unwrap()
    }

    pub(super) fn has_vacation_reply(&self, reply: Value) {
        *self.backend.vacation.lock().unwrap() = reply;
    }

    pub(super) fn server_refuses(&self, status: u16, body: Value) {
        *self.backend.refusal.lock().unwrap() = Some((status, body));
    }

    pub(super) fn server_fails_at(&self, end: &'static str, status: u16) {
        *self.backend.fails_at.lock().unwrap() = Some((end, status));
    }

    pub(super) fn replies_get_lost(&self) {
        self.backend.replies_lost.store(true, Ordering::SeqCst);
    }

    pub(super) fn server_refuses_after_one_change(&self) {
        let backend = self.backend.clone();
        let refuse = move || *backend.refusal.lock().unwrap() = Some((400, json!({"error": "not allowed"})));
        *self.backend.after_change.lock().unwrap() = Some(Box::new(refuse));
    }

    pub(super) fn access_ends_after_one_change(&self) {
        let db = self.db.clone();
        let turn_off = move || apps::set_turned_on(&db, false).unwrap();
        *self.backend.after_change.lock().unwrap() = Some(Box::new(turn_off));
    }

    pub(super) fn server_wants_a_copy_for(&self, address: &'static str) {
        *self.backend.wants_copy_for.lock().unwrap() = Some(address);
    }

    pub(super) fn after_one_change(&self, then: impl FnOnce() + Send + 'static) {
        *self.backend.after_change.lock().unwrap() = Some(Box::new(then));
    }

    pub(super) fn access_returns(&self) {
        apps::set_turned_on(&self.db, true).unwrap();
    }

    pub(super) fn changes_take_a_while(&self) {
        self.backend.slow.store(true, Ordering::SeqCst);
    }

    pub(super) fn contacts_fail(&self) {
        self.backend.contacts_fail.store(true, Ordering::SeqCst);
    }

    pub(super) fn plan_ends(&self) {
        self.backend.plan_ended.store(true, Ordering::SeqCst);
    }

    pub(super) fn encryption_setting(&self, saved: Value) {
        *self.backend.encryption_setting.lock().unwrap() = Some(saved);
    }

    pub(super) fn sends_answer(&self, status: u16) {
        self.backend.send_status.store(status, Ordering::SeqCst);
    }

    pub(super) fn next_send_is_refused(&self, code: &str, reason: &str) {
        *self.backend.send_refusal.lock().unwrap() = Some(json!({"error": reason, "code": code}));
    }

    pub(super) fn sent(&self) -> Vec<Value> {
        self.backend.sent()
    }

    pub(super) fn asked_the_server(&self, route: &str) -> Vec<Value> {
        self.backend.to(route)
    }

    pub(super) fn put_letter(&self, letter: Letter<'_>) {
        self.put(letter);
    }

    pub(super) fn fail_sends(&self, status: u16) {
        self.backend.send_status.store(status, Ordering::SeqCst);
    }

    pub(super) fn fail_sends_to(&self, address: &str) {
        *self.backend.unreachable.lock().unwrap() = address.to_string();
    }

    pub(super) fn without_ability(&self, ability: Ability) {
        let mut access = Access::new(Mode::AskFirst);
        access.abilities.remove(&ability);
        apps::set_access(&self.db, &self.app_id, &access).unwrap();
    }

    pub(super) async fn tool_names(&self) -> Vec<String> {
        let tools = self.gateway.tools(&self.app_id, &self.token, NOW).await;
        tools.ok().unwrap().into_iter().map(|tool| tool.name.to_string()).collect()
    }

    fn addressed_to(&self, id: &str, recipients: &str) {
        self.db
            .with_conn(|conn| {
                conn.execute(
                    "UPDATE message_cache SET recipients = ?2 WHERE aster_id = ?1",
                    [id, recipients],
                )
            })
            .unwrap();
    }

    pub(super) fn attach(&self, id: &str, name: &str) {
        let part = CachedAttachment {
            seq: 0,
            name: name.to_string(),
            content_type: "application/pdf".to_string(),
            content_id: None,
            is_inline: false,
            size: 4,
            data: b"%PDF".to_vec(),
        };
        self.db.replace_message_attachments(id, &[part]).unwrap();
    }
}

fn hello() -> Value {
    json!({"to": ["rosa@friends.test"], "subject": "Friday", "body": "See you at noon."})
}

#[tokio::test]
async fn a_draft_is_saved_without_a_prompt() {
    let office = office().await;
    let text = office.ok("save_draft", hello()).await;
    assert!(text.contains("7d4c1f0e-3f55-4a0e-9d0f-0a8a4a0f6b11"), "{text}");
    assert_eq!(office.backend.to("POST /mail/v1/drafts").len(), 1);
    assert!(office.backend.sent().is_empty());
    assert_eq!(office.outcomes(), [("save_draft".to_string(), 1, Outcome::Done)]);
    assert!(office.waiting().await.is_empty());
}

#[tokio::test]
async fn nothing_is_sent_until_the_user_says_yes() {
    let office = office().await;
    let call = office.start("send_mail", hello());
    let question = office.question().await;
    assert_eq!(question["title"], "Send an email");
    assert_eq!(question["app"], "Claude");
    assert_eq!(question["body"], "See you at noon.");
    let fields = question["fields"].to_string();
    assert!(fields.contains("rosa@friends.test") && fields.contains("Friday"), "{fields}");
    assert!(fields.contains("maya@aster.test"), "{fields}");
    assert!(office.backend.sent().is_empty());

    office.reply_to_question(true, false).await;
    let reply = Office::finish(call).await;
    assert!(!reply.failed, "{}", reply.text);
    let sent = office.backend.sent();
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0]["to"], json!(["rosa@friends.test"]));
    assert_eq!(sent[0]["subject"], "Friday");
    assert_eq!(office.outcomes(), [("send_mail".to_string(), 1, Outcome::Approved)]);
}

#[tokio::test]
async fn a_no_sends_nothing() {
    let office = office().await;
    let call = office.start("send_mail", hello());
    office.reply_to_question(false, false).await;
    let reply = Office::finish(call).await;
    assert!(reply.failed);
    assert!(reply.text.contains("said no"), "{}", reply.text);
    assert!(office.backend.sent().is_empty());
    assert_eq!(office.outcomes(), [("send_mail".to_string(), 1, Outcome::Declined)]);
}

#[tokio::test]
async fn always_allow_ends_the_prompts_for_that_person_only() {
    let office = office().await;
    let call = office.start("send_mail", hello());
    let question = office.reply_to_question(true, true).await;
    assert_eq!(question["people"], json!(["rosa@friends.test"]));
    assert!(!Office::finish(call).await.failed);

    office
        .ok(
            "send_mail",
            json!({"to": ["rosa@friends.test"], "subject": "Again", "body": "Hi"}),
        )
        .await;
    assert_eq!(office.backend.sent().len(), 2);

    let both = json!({"to": ["rosa@friends.test", "lee@else.test"], "subject": "Hi", "body": "Hi"});
    let call = office.start("send_mail", both);
    let question = office.reply_to_question(false, false).await;
    assert_eq!(question["people"], json!(["lee@else.test"]));
    assert!(Office::finish(call).await.failed);
}

#[tokio::test]
async fn automatic_sends_to_known_people_and_asks_about_new_ones() {
    let office = office().await;
    office.mode(Mode::Automatic);
    office.wrote_to_rosa();
    office.ok("send_mail", hello()).await;
    assert_eq!(office.backend.sent().len(), 1);
    assert_eq!(office.outcomes(), [("send_mail".to_string(), 1, Outcome::Done)]);

    let new = json!({"to": ["lee@else.test"], "subject": "Hi", "body": "Hi"});
    let call = office.start("send_mail", new);
    office.reply_to_question(false, false).await;
    assert!(Office::finish(call).await.failed);
    assert_eq!(office.backend.sent().len(), 1);
}

#[tokio::test]
async fn automatic_asks_after_a_burst_and_one_yes_covers_the_next_ones() {
    let office = office().await;
    office.mode(Mode::Automatic);
    office.wrote_to_rosa();
    let app = apps::list(&office.db).unwrap().remove(0);
    let send = Action::SendMail(Recipients::AllKnown, MailContent::Written);
    for _ in 0..activity::BURST_SENDS {
        activity::record(&office.db, &app, send, 1, Outcome::Done, NOW - 5).unwrap();
    }
    let call = office.start("send_mail", hello());
    let question = office.reply_to_question(true, false).await;
    assert!(question.to_string().contains("covers the next 25"), "{question}");
    assert!(!Office::finish(call).await.failed);
    office
        .ok(
            "send_mail",
            json!({"to": ["rosa@friends.test"], "subject": "Next", "body": "Hi"}),
        )
        .await;
    assert_eq!(office.backend.sent().len(), 2);
}

#[tokio::test]
async fn a_yes_to_someone_new_counts_toward_a_burst() {
    let office = office().await;
    office.mode(Mode::Automatic);
    office.wrote_to_rosa();
    let app = apps::list(&office.db).unwrap().remove(0);
    let send = Action::SendMail(Recipients::AllKnown, MailContent::Written);
    for _ in 1..activity::BURST_SENDS {
        activity::record(&office.db, &app, send, 1, Outcome::Done, NOW - 5).unwrap();
    }
    let new = json!({"to": ["lee@else.test"], "subject": "Hi", "body": "Hi"});
    let call = office.start("send_mail", new);
    office.reply_to_question(true, false).await;
    assert!(!Office::finish(call).await.failed);

    let call = office.start("send_mail", hello());
    office.reply_to_question(false, false).await;
    assert!(Office::finish(call).await.failed);
    assert_eq!(office.backend.sent().len(), 1);
}

#[tokio::test]
async fn the_same_call_twice_asks_once_and_sends_once() {
    let office = office().await;
    let first = office.start("send_mail", hello());
    office.question().await;
    let second = office.start("send_mail", hello());
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(office.waiting().await.len(), 1);
    office.reply_to_question(true, false).await;
    assert!(!Office::finish(first).await.failed);
    assert!(!Office::finish(second).await.failed);
    assert_eq!(office.backend.sent().len(), 1);

    let text = office.refused("send_mail", hello()).await;
    assert!(text.contains("already sent"), "{text}");
    assert_eq!(office.backend.sent().len(), 1);
}

#[tokio::test]
async fn cc_and_bcc_people_are_shown_and_receive_it() {
    let office = office().await;
    let mut args = hello();
    args["cc"] = json!(["lee@else.test"]);
    args["bcc"] = json!(["quiet@else.test"]);
    let call = office.start("send_mail", args);
    let question = office.reply_to_question(true, false).await;
    let fields = question["fields"].to_string();
    assert!(fields.contains("lee@else.test") && fields.contains("quiet@else.test"), "{fields}");
    assert!(!Office::finish(call).await.failed);
    let sent = office.backend.sent();
    assert_eq!(sent[0]["cc"], json!(["lee@else.test"]));
    assert_eq!(sent[0]["bcc"], json!(["quiet@else.test"]));
}

#[tokio::test]
async fn a_reply_goes_to_the_sender_from_the_address_that_got_the_mail() {
    let office = office().await;
    office.put(LETTER);
    office
        .db
        .with_conn(|conn| {
            conn.execute(
                "UPDATE message_cache SET recipients = 'Shop <shop@aster.test>, lee@else.test'
                 WHERE aster_id = 'm1'",
                [],
            )
        })
        .unwrap();
    let call = office.start("send_mail", json!({"reply_to": "m1", "body": "Yes, I am."}));
    let question = office.reply_to_question(true, false).await;
    assert_eq!(
        question["fields"],
        json!([
            ["From", "shop@aster.test"],
            ["To", "rosa@friends.test"],
            ["Subject", "Re: Lunch on Friday"]
        ])
    );
    let reply = Office::finish(call).await;
    assert!(!reply.failed, "{}", reply.text);
    for line in [
        "From: shop@aster.test",
        "To: rosa@friends.test",
        "Subject: Re: Lunch on Friday",
        "Conversation: a reply to message [m1]",
        "Encrypted end to end: not confirmed",
    ] {
        assert!(reply.text.contains(line), "{line}: {}", reply.text);
    }

    let all = json!({"reply_to": "m1", "reply_all": true, "body": "Yes, all."});
    let call = office.start("send_mail", all);
    let question = office.reply_to_question(false, false).await;
    assert_eq!(question["people"], json!(["rosa@friends.test", "lee@else.test"]));
    Office::finish(call).await;
}

#[tokio::test]
async fn only_the_users_own_addresses_can_send() {
    let office = office().await;
    office.alias("alias-1", "shop", true, None);
    let mut args = hello();
    args["from"] = json!("boss@aster.test");
    let text = office.refused("send_mail", args).await;
    assert!(text.contains("shop@aster.test"), "{text}");
    assert!(office.backend.sent().is_empty());
}

#[tokio::test]
async fn mail_blocked_while_the_question_waits_is_not_sent() {
    let office = office().await;
    office.put(LETTER);
    let call = office.start("send_mail", json!({"reply_to": "m1", "body": "Yes."}));
    office.question().await;
    office.block_sender("rosa@friends.test");
    office.reply_to_question(true, false).await;
    assert!(Office::finish(call).await.failed);
    assert!(office.backend.sent().is_empty());
}

#[tokio::test]
async fn an_ability_turned_off_while_the_question_waits_wins() {
    let office = office().await;
    let call = office.start("send_mail", hello());
    office.question().await;
    office.mode(Mode::ReadOnly);
    office.reply_to_question(true, false).await;
    let reply = Office::finish(call).await;
    assert!(reply.failed);
    assert!(reply.text.contains("only read"), "{}", reply.text);
    assert!(office.backend.sent().is_empty());
}

#[tokio::test]
async fn disconnecting_or_turning_off_cancels_waiting_questions() {
    for request in [
        json!({"do": "disconnect", "app": "Claude"}),
        json!({"do": "turn_off"}),
    ] {
        let office = office().await;
        let call = office.start("send_mail", hello());
        office.question().await;
        office.owner(request).await;
        assert!(office.waiting().await.is_empty());
        assert!(Office::finish(call).await.failed);
        assert!(office.backend.sent().is_empty());
    }
}

#[tokio::test]
async fn a_stopped_bridge_cancels_waiting_questions() {
    for reason in [StopReason::UserRequested, StopReason::AccessRevoked] {
        let office = office().await;
        let call = office.start("send_mail", hello());
        let question = office.question().await;
        office.stop.send(Some(reason)).unwrap();
        assert!(Office::finish(call).await.failed);
        let id = question["id"].clone();
        let answer = office
            .owner(json!({"do": "answer", "id": id, "yes": true, "always": false}))
            .await;
        assert_eq!(answer["problem"]["code"], "not_found");
        assert!(office.backend.sent().is_empty());
    }
}

#[tokio::test]
async fn an_answer_to_nothing_is_a_plain_problem() {
    let office = office().await;
    let answer = office
        .owner(json!({"do": "answer", "id": "00000000", "yes": true, "always": false}))
        .await;
    assert_eq!(answer["problem"]["code"], "not_found");
}

#[tokio::test]
async fn read_only_and_abilities_refuse_before_anything_happens() {
    let office = office().await;
    office.put(LETTER);
    office.mode(Mode::ReadOnly);
    for (tool, args) in [
        ("send_mail", hello()),
        ("save_draft", hello()),
        ("trash_mail", json!({"message_ids": ["m1"]})),
        ("report_spam", json!({"message_ids": ["m1"]})),
        ("not_spam", json!({"message_ids": ["m1"]})),
        ("block_mail_from", json!({"addresses": ["ads@shop.test"]})),
        ("unblock_mail_from", json!({"addresses": ["ads@shop.test"]})),
        ("unsubscribe", json!({"message_id": "m1"})),
        ("delete_forever", json!({"message_ids": ["m1"]})),
    ] {
        let text = office.refused(tool, args).await;
        assert!(text.contains("only read"), "{tool}: {text}");
    }
    let mut access = Access::new(Mode::AskFirst);
    access.abilities.remove(&Ability::Organize);
    apps::set_access(&office.db, &office.app_id, &access).unwrap();
    let text = office
        .refused("trash_mail", json!({"message_ids": ["m1"]}))
        .await;
    assert!(text.contains("ability is off"), "{text}");
    assert_eq!(office.folder_of("m1"), "inbox");
    assert!(office.backend.calls.lock().unwrap().is_empty());
}

#[tokio::test]
async fn organizing_needs_no_prompt() {
    let office = office().await;
    office.put(LETTER);
    office.put(Letter { id: "m2", ..LETTER });
    let both = json!(["m1", "m2"]);

    office
        .ok("move_mail", json!({"message_ids": both, "folder": "Archive"}))
        .await;
    assert_eq!(office.folder_of("m1"), "archive");
    assert_eq!(office.folder_of("m2"), "archive");

    office
        .ok(
            "mark_mail",
            json!({"message_ids": both, "read": true, "starred": true}),
        )
        .await;
    let flags = office.db.get_cached_message("m1").unwrap().unwrap().flags;
    assert_eq!(flags & 5, 5);

    office
        .ok("label_mail", json!({"message_ids": ["m1"], "add": ["Trips"]}))
        .await;
    let tag = office.db.list_custom_tags().unwrap().remove(0);
    assert_eq!(tag.name, "Trips");
    assert_eq!(tagged(&office, &tag.tag_token), ["m1"]);
    office
        .ok("label_mail", json!({"message_ids": ["m1"], "remove": ["trips"]}))
        .await;
    assert!(tagged(&office, &tag.tag_token).is_empty());

    office.ok("trash_mail", json!({"message_ids": both})).await;
    assert_eq!(office.folder_of("m1"), "trash");
    assert!(office.waiting().await.is_empty());
    let counts: Vec<_> = office.outcomes().iter().map(|one| (one.1, one.2)).collect();
    assert_eq!(
        counts,
        [
            (2, Outcome::Done),
            (2, Outcome::Done),
            (1, Outcome::Done),
            (1, Outcome::Done),
            (2, Outcome::Done)
        ]
    );
}

#[tokio::test]
async fn two_requests_at_once_share_a_new_label() {
    let office = office().await;
    office.put(LETTER);
    office.put(Letter { id: "m2", ..LETTER });
    tokio::join!(
        office.ok("label_mail", json!({"message_ids": ["m1"], "add": ["Trips"]})),
        office.ok("label_mail", json!({"message_ids": ["m2"], "add": ["Trips"]})),
    );
    let tags = office.db.list_custom_tags().unwrap();
    assert_eq!(tags.len(), 1);
    assert_eq!(office.asked_the_server("POST /mail/v1/tags").len(), 1);
    let mut both = tagged(&office, &tags[0].tag_token);
    both.sort();
    assert_eq!(both, ["m1", "m2"]);
}

fn tagged(office: &Office, token: &str) -> Vec<String> {
    office
        .db
        .with_conn(|conn| {
            conn.prepare("SELECT aster_id FROM message_tag WHERE tag_token = ?1")?
                .query_map([token], |row| row.get(0))?
                .collect()
        })
        .unwrap()
}

#[tokio::test]
async fn removing_a_label_that_does_not_exist_explains() {
    let office = office().await;
    office.put(LETTER);
    let text = office
        .refused("label_mail", json!({"message_ids": ["m1"], "remove": ["Nope"]}))
        .await;
    assert!(text.contains("Nope"), "{text}");
    assert!(office.db.list_custom_tags().unwrap().is_empty());
}

#[tokio::test]
async fn deleting_forever_asks_once_for_the_whole_batch() {
    let office = office().await;
    office.mode(Mode::Automatic);
    office.put(LETTER);
    office.put(Letter { id: "m2", subject: "Old news", ..LETTER });
    let call = office.start("delete_forever", json!({"message_ids": ["m1", "m2", "m1"]}));
    let question = office.question().await;
    assert_eq!(question["title"], "Delete 2 emails forever");
    assert!(question["body"].as_str().unwrap().contains("Old news"));
    assert_eq!(question["people"], json!([]));
    assert_eq!(office.folder_of("m1"), "inbox");
    office.reply_to_question(true, false).await;
    let reply = Office::finish(call).await;
    assert!(!reply.failed, "{}", reply.text);
    assert!(office.db.get_cached_message("m1").unwrap().is_none());
    assert!(office.db.get_cached_message("m2").unwrap().is_none());
    assert_eq!(
        office.outcomes(),
        [("delete_forever".to_string(), 2, Outcome::Approved)]
    );
}

#[tokio::test]
async fn blocked_mail_is_refused_by_every_change() {
    let office = office().await;
    office.put(LETTER);
    office.put(Letter { id: "m2", sender: "lee@else.test", ..LETTER });
    office.block_sender("rosa@friends.test");
    let ids = json!(["m2", "m1"]);
    for (tool, args) in [
        ("move_mail", json!({"message_ids": ids, "folder": "Archive"})),
        ("label_mail", json!({"message_ids": ids, "add": ["Trips"]})),
        ("mark_mail", json!({"message_ids": ids, "read": true})),
        ("trash_mail", json!({"message_ids": ids})),
        ("report_spam", json!({"message_ids": ids})),
        ("not_spam", json!({"message_ids": ids})),
        ("delete_forever", json!({"message_ids": ids})),
        ("forward_message", json!({"message_id": "m1", "to": ["lee@else.test"]})),
        ("send_mail", json!({"reply_to": "m1", "body": "Hi"})),
        ("save_draft", json!({"reply_to": "m1", "body": "Hi"})),
        ("send_draft", json!({"message_id": "m1"})),
        ("unsubscribe", json!({"message_id": "m1"})),
    ] {
        let text = office.refused(tool, args).await;
        assert!(text.contains("no message with the ID \"m1\""), "{tool}: {text}");
    }
    assert_eq!(office.folder_of("m2"), "inbox");
    assert!(office.backend.calls.lock().unwrap().is_empty());
    assert!(office.outcomes().iter().all(|one| one.2 == Outcome::Blocked));
}

#[tokio::test]
async fn mail_cannot_be_moved_into_a_blocked_folder() {
    let office = office().await;
    office.put(LETTER);
    blocks::add(&office.db, &Target::Folder("archive".to_string()), None, NOW).unwrap();
    let text = office
        .refused("move_mail", json!({"message_ids": ["m1"], "folder": "Archive"}))
        .await;
    assert!(text.contains("There is no folder named \"Archive\""), "{text}");
    assert_eq!(office.folder_of("m1"), "inbox");
}

#[tokio::test]
async fn spam_is_reported_and_brought_back_in_batches_without_a_prompt() {
    let office = office().await;
    office.put(LETTER);
    office.put(Letter { id: "m2", folder: "trash", ..LETTER });
    let both = json!({"message_ids": ["m1", "m2"]});

    office.ok("report_spam", both.clone()).await;
    assert_eq!((office.folder_of("m1"), office.folder_of("m2")), ("spam".into(), "spam".into()));
    office.ok("not_spam", both).await;
    assert_eq!((office.folder_of("m1"), office.folder_of("m2")), ("inbox".into(), "inbox".into()));

    assert!(office.waiting().await.is_empty());
    assert_eq!(
        office.outcomes(),
        [
            ("report_spam".to_string(), 2, Outcome::Done),
            ("not_spam".to_string(), 2, Outcome::Done)
        ]
    );
    let calls = office.backend.calls.lock().unwrap();
    assert!(!calls.is_empty());
    assert!(calls.iter().all(|(made, _)| made.contains("/messages/")), "{calls:?}");
}

#[tokio::test]
async fn only_received_mail_is_spam_and_only_spam_is_brought_back() {
    let office = office().await;
    office.put(LETTER);
    office.put(Letter { id: "d1", folder: "drafts", ..LETTER });
    office.put(Letter { id: "s1", folder: "sent", ..LETTER });
    office.put(Letter { id: "j1", folder: "spam", ..LETTER });
    for id in ["d1", "s1"] {
        let text = office.refused("report_spam", json!({"message_ids": ["m1", id]})).await;
        assert!(text.contains(id) && text.contains("Nothing changed"), "{text}");
    }
    let text = office.refused("not_spam", json!({"message_ids": ["j1", "m1"]})).await;
    assert!(text.contains("m1") && text.contains("Nothing changed"), "{text}");
    assert_eq!(office.folder_of("m1"), "inbox");
    assert_eq!(office.folder_of("j1"), "spam");
    assert!(office.backend.calls.lock().unwrap().is_empty());
}

#[tokio::test]
async fn spam_tools_stay_out_of_blocked_folders() {
    let office = office().await;
    office.put(LETTER);
    office.put(Letter { id: "j1", folder: "spam", ..LETTER });
    blocks::add(&office.db, &Target::Folder("spam".to_string()), None, NOW).unwrap();
    let text = office.refused("report_spam", json!({"message_ids": ["m1"]})).await;
    assert!(text.contains("There is no folder named \"Spam\""), "{text}");
    let text = office.refused("not_spam", json!({"message_ids": ["j1"]})).await;
    assert!(text.contains("no message with the ID \"j1\""), "{text}");
    assert_eq!(office.folder_of("m1"), "inbox");
    assert_eq!(office.folder_of("j1"), "spam");
}

#[tokio::test]
async fn a_forward_always_asks_and_carries_the_attachments() {
    let office = office().await;
    office.mode(Mode::Automatic);
    office.wrote_to_rosa();
    office.put(LETTER);
    office.attach("m1", "menu.pdf");
    let call = office.start(
        "forward_message",
        json!({"message_id": "m1", "to": ["rosa@friends.test"], "note": "Look at this"}),
    );
    let question = office.reply_to_question(true, false).await;
    assert_eq!(question["title"], "Forward an email");
    let shown = question.to_string();
    assert!(shown.contains("menu.pdf") && shown.contains("Fwd: Lunch on Friday"), "{shown}");
    let body = question["body"].as_str().unwrap();
    assert!(body.contains("Look at this") && body.contains("Are you free for lunch?"), "{body}");
    let reply = Office::finish(call).await;
    assert!(!reply.failed, "{}", reply.text);
    let sent = office.backend.sent();
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0]["attachments"].as_array().unwrap().len(), 1);
    assert!(reply.text.contains("Attachments: menu.pdf"), "{}", reply.text);
    assert!(reply.text.contains("Conversation: a new one"), "{}", reply.text);
}

#[tokio::test]
async fn a_forward_shows_the_date_in_local_time() {
    let office = office().await;
    office.put(LETTER);
    let kept = office.db.get_cached_message("m1").unwrap().unwrap();
    let expected = super::mail::when(kept.date.as_deref(), "%a, %d %b %Y %H:%M %:z");
    let call = office.start("forward_message", json!({"message_id": "m1", "to": ["rosa@friends.test"]}));
    let question = office.reply_to_question(false, false).await;
    let body = question["body"].as_str().unwrap();
    assert!(body.contains(&format!("Date: {expected}")), "{expected}: {body}");
    Office::finish(call).await;
}

#[tokio::test]
async fn a_forward_leaves_out_what_a_blocked_sender_wrote() {
    let office = office().await;
    office.put(Letter {
        body: "Lunch?\n\nOn Friday, doctor@clinic.test wrote:\n> A private diagnosis",
        ..LETTER
    });
    let block = Target::Sender("clinic.test".to_string());
    blocks::add(&office.db, &block, None, NOW).unwrap();
    let call = office.start(
        "forward_message",
        json!({"message_id": "m1", "to": ["rosa@friends.test"]}),
    );
    let question = office.reply_to_question(false, false).await;
    let body = question["body"].as_str().unwrap();
    assert!(body.contains("Lunch?") && !body.contains("diagnosis"), "{body}");
    Office::finish(call).await;
}

#[tokio::test]
async fn an_approved_email_never_leaves_without_its_attachment() {
    for (tool, id, folder, gone) in [
        ("forward_message", "m1", "inbox", false),
        ("forward_message", "m1", "inbox", true),
        ("send_draft", "d1", "drafts", false),
        ("send_draft", "d1", "drafts", true),
    ] {
        let office = office().await;
        office.put(Letter { id, folder, ..LETTER });
        office.addressed_to(id, "rosa@friends.test");
        office.attach(id, "menu.pdf");
        office.db.set_attachments_state(id, ATTACHMENTS_ON_DEMAND).unwrap();
        if gone {
            office
                .db
                .with_conn(|conn| {
                    conn.execute(
                        "UPDATE message_cache SET raw_headers = '{\"no_attachments_listed\":true}' WHERE aster_id = ?1",
                        [id],
                    )
                })
                .unwrap();
        }
        let args = match tool {
            "forward_message" => json!({"message_id": id, "to": ["rosa@friends.test"]}),
            _ => json!({"message_id": id}),
        };
        let call = office.start(tool, args);
        let question = office.question().await;
        assert!(question.to_string().contains("menu.pdf"), "{question}");
        office.reply_to_question(true, false).await;
        let reply = Office::finish(call).await;
        assert!(reply.failed, "{tool}: {}", reply.text);
        assert!(office.backend.sent().is_empty(), "{tool}");
        let left = office.db.get_message_attachment_meta(id).unwrap();
        assert_eq!(left.is_empty(), gone, "{tool}");
    }
}

#[tokio::test]
async fn an_email_with_missing_attachments_is_not_offered() {
    for state in [ATTACHMENTS_PENDING, ATTACHMENTS_FAILED] {
        let office = office().await;
        office.put(LETTER);
        office.put(Letter { id: "d1", folder: "drafts", ..LETTER });
        office.addressed_to("d1", "rosa@friends.test");
        for id in ["m1", "d1"] {
            office.db.set_attachments_state(id, state).unwrap();
        }
        let forward = json!({"message_id": "m1", "to": ["rosa@friends.test"]});
        for (tool, args) in [("forward_message", forward), ("send_draft", json!({"message_id": "d1"}))] {
            let text = office.refused(tool, args).await;
            assert!(text.contains("attachments"), "{tool}: {text}");
        }
    }
}

#[tokio::test]
async fn a_draft_with_attachments_always_asks() {
    let office = office().await;
    office.mode(Mode::Automatic);
    office.wrote_to_rosa();
    office.put(Letter { id: "d1", folder: "drafts", ..LETTER });
    office.addressed_to("d1", "rosa@friends.test");
    office.attach("d1", "salary.pdf");
    let call = office.start("send_draft", json!({"message_id": "d1"}));
    let question = office.reply_to_question(false, false).await;
    assert!(question.to_string().contains("salary.pdf"), "{question}");
    Office::finish(call).await;
    assert!(office.backend.sent().is_empty());
}

#[tokio::test]
async fn a_saved_draft_can_be_sent_after_a_yes() {
    let office = office().await;
    office.ok("save_draft", hello()).await;
    let id = "7d4c1f0e-3f55-4a0e-9d0f-0a8a4a0f6b11";
    let call = office.start("send_draft", json!({"message_id": id}));
    let question = office.reply_to_question(true, false).await;
    assert!(question["fields"].to_string().contains("rosa@friends.test"));
    assert_eq!(question["body"], "See you at noon.");
    let reply = Office::finish(call).await;
    assert!(!reply.failed, "{}", reply.text);
    assert!(reply.text.starts_with("Sent."), "{}", reply.text);
    assert!(reply.text.contains("From: maya@aster.test"), "{}", reply.text);
    assert!(reply.text.contains("To: rosa@friends.test"), "{}", reply.text);
    assert_eq!(office.backend.sent().len(), 1);
    assert!(office
        .db
        .get_cached_message(id)
        .unwrap()
        .is_none_or(|kept| kept.folder != "drafts"));
}

#[tokio::test]
async fn a_sent_draft_says_whether_it_was_encrypted_end_to_end() {
    let office = office().await;
    office.ok("save_draft", hello()).await;
    let id = "7d4c1f0e-3f55-4a0e-9d0f-0a8a4a0f6b11";
    let call = office.start("send_draft", json!({"message_id": id}));
    office.reply_to_question(true, false).await;
    let reply = Office::finish(call).await;
    assert!(reply.text.contains("Encrypted end to end: not confirmed"), "{}", reply.text);

    let office = self::office().await;
    {
        let account = crate::crypto::recipient_trust::tests::owner("sender");
        let keys = crate::crypto::internal_send::tests::sending_session(&account);
        let mut keys = keys.write().await;
        let mut session = office.ctx.session.write().await;
        session.username = keys.username.clone();
        session.email = keys.email.clone();
        session.identity_key = keys.identity_key.take();
        session.ratchet_keys = std::mem::take(&mut keys.ratchet_keys);
        session.send_identities = vec![identity("sender@astermail.org", SendIdentityKind::Primary, "primary")];
    }
    let mut letter = hello();
    letter["to"] = json!(["sender@astermail.org"]);
    office.ok("save_draft", letter).await;
    let text = office.ok("send_draft", json!({"message_id": id})).await;
    assert_eq!(office.backend.sent()[0]["is_e2e_encrypted"], true);
    assert!(text.contains("Encrypted end to end: yes"), "{text}");
}

#[tokio::test]
async fn a_saved_draft_is_shown_exactly_as_it_will_arrive() {
    let office = office().await;
    let body = "Pay &#x202E;321&#x202C; to <b>Rosa</b> &copy; &lt;now&gt;";
    let mut letter = hello();
    letter["body"] = json!(body);
    office.ok("save_draft", letter).await;
    let id = "7d4c1f0e-3f55-4a0e-9d0f-0a8a4a0f6b11";
    let kept = office.db.get_cached_message(id).unwrap().unwrap();
    let kept = kept.body_text.unwrap_or_default();
    assert!(kept.contains("&amp;#x202E;321"), "{kept}");
    let call = office.start("send_draft", json!({"message_id": id}));
    let question = office.reply_to_question(false, false).await;
    assert_eq!(question["body"], body);
    Office::finish(call).await;
}

#[tokio::test]
async fn a_draft_that_changes_while_waiting_is_not_sent() {
    let office = office().await;
    office.ok("save_draft", hello()).await;
    let id = "7d4c1f0e-3f55-4a0e-9d0f-0a8a4a0f6b11";
    let call = office.start("send_draft", json!({"message_id": id}));
    office.question().await;
    office
        .db
        .with_conn(|conn| {
            conn.execute(
                "UPDATE message_cache SET recipients = 'other@else.test' WHERE aster_id = ?1",
                [id],
            )
        })
        .unwrap();
    office.reply_to_question(true, false).await;
    let reply = Office::finish(call).await;
    assert!(reply.failed);
    assert!(reply.text.contains("changed"), "{}", reply.text);
    assert!(office.backend.sent().is_empty());
}

#[tokio::test]
async fn mail_that_is_not_a_draft_cannot_be_sent_as_one() {
    let office = office().await;
    office.put(LETTER);
    let text = office.refused("send_draft", json!({"message_id": "m1"})).await;
    assert!(text.contains("isn't a draft"), "{text}");
}

#[tokio::test]
async fn a_rejected_send_says_so_and_can_be_tried_again() {
    let office = office().await;
    people::allow_always(&office.db, &office.app_id, &["rosa@friends.test".to_string()], NOW).unwrap();
    office.backend.send_status.store(400, Ordering::SeqCst);
    office.refused("send_mail", hello()).await;
    assert_eq!(office.outcomes(), [("send_mail".to_string(), 0, Outcome::Failed)]);
    assert!(office.db.outbox_list_pending().unwrap().is_empty());
    office.backend.send_status.store(0, Ordering::SeqCst);
    office.ok("send_mail", hello()).await;
}

#[tokio::test]
async fn a_send_without_a_connection_waits_in_the_outbox() {
    let office = office_at("http://127.0.0.1:1", Arc::new(Backend::default()));
    people::allow_always(&office.db, &office.app_id, &["rosa@friends.test".to_string()], NOW).unwrap();
    let text = office.ok("send_mail", hello()).await;
    assert!(text.contains("can't be reached") && text.contains("back online"), "{text}");
    assert!(text.contains("From: maya@aster.test") && !text.contains("Encrypted"), "{text}");
    assert_eq!(office.db.outbox_list_pending().unwrap().len(), 1);
    office.refused("send_mail", hello()).await;
    assert_eq!(office.db.outbox_list_pending().unwrap().len(), 1);
}

#[tokio::test]
async fn a_send_that_a_reachable_server_puts_off_does_not_blame_the_connection() {
    for status in [429, 500, 503] {
        let office = office().await;
        people::allow_always(&office.db, &office.app_id, &["rosa@friends.test".to_string()], NOW).unwrap();
        office.fail_sends(status);
        let text = office.ok("send_mail", hello()).await;
        assert!(text.contains("rosa@friends.test") && text.contains("outbox"), "{status}: {text}");
        assert!(text.contains("tries again"), "{status}: {text}");
        assert!(!text.contains("can't be reached") && !text.contains("back online"), "{status}: {text}");
        assert_eq!(office.db.outbox_list_pending().unwrap().len(), 1);
    }
}

#[tokio::test]
async fn a_send_that_cannot_be_confirmed_or_kept_says_to_check_sent() {
    let office = office_at("http://127.0.0.1:1", Arc::new(Backend::default()));
    people::allow_always(&office.db, &office.app_id, &["rosa@friends.test".to_string()], NOW).unwrap();
    office
        .db
        .with_conn(|conn| {
            conn.execute_batch(
                "CREATE TRIGGER full BEFORE INSERT ON outbox BEGIN SELECT RAISE(ABORT, 'full'); END;",
            )
        })
        .unwrap();
    let text = office.refused("send_mail", hello()).await;
    assert!(text.contains("Check Sent"), "{text}");
}

#[tokio::test]
async fn bad_arguments_explain_what_to_fix() {
    let office = office().await;
    office.put(LETTER);
    let many: Vec<String> = (0..51).map(|number| format!("x{number}")).collect();
    for (tool, args, expected) in [
        ("send_mail", json!({"subject": "Hi", "body": "Hi"}), "\"to\""),
        ("send_mail", json!({"to": ["rosa"], "body": "Hi"}), "isn't an email address"),
        ("send_mail", json!({"to": [7], "body": "Hi"}), "\"to\""),
        ("send_mail", json!({"to": ["a@b.test"], "body": "Hi", "extra": 1}), "extra"),
        ("send_mail", json!({"to": ["a@b.test"]}), "\"body\""),
        ("move_mail", json!({"message_ids": [], "folder": "Archive"}), "message_ids"),
        ("move_mail", json!({"message_ids": many, "folder": "Archive"}), "50"),
        ("move_mail", json!({"message_ids": ["m1"], "folder": "Nowhere"}), "Nowhere"),
        ("move_mail", json!({"message_ids": ["m1"], "folder": "Drafts"}), "Drafts"),
        ("mark_mail", json!({"message_ids": ["m1"]}), "\"read\""),
        ("label_mail", json!({"message_ids": ["m1"]}), "\"add\""),
    ] {
        let text = office.refused(tool, args.clone()).await;
        assert!(text.contains(expected), "{tool} {args}: {text}");
    }
    assert!(office.backend.calls.lock().unwrap().is_empty());
}

#[tokio::test]
async fn a_single_address_may_be_plain_text() {
    let office = office().await;
    office
        .ok(
            "save_draft",
            json!({"to": "Rosa Diaz <rosa@friends.test>", "subject": "Hi", "body": "Hi"}),
        )
        .await;
}

#[tokio::test(start_paused = true)]
async fn a_long_wait_hands_out_a_request_id_and_then_expires() {
    let office = office_at("http://127.0.0.1:1", Arc::new(Backend::default()));
    let reply = office.call("send_mail", hello()).await;
    assert!(!reply.failed);
    let id = office.waiting().await[0]["id"].as_str().unwrap().to_string();
    assert!(reply.text.contains(&id), "{}", reply.text);
    assert!(reply.text.contains("check_request"), "{}", reply.text);

    let other = apps::connect(&office.db, "Cursor", Mode::AskFirst, NOW).unwrap();
    let peek = office
        .gateway
        .call(
            &other.app.id,
            &other.token,
            "check_request",
            json!({"request_id": id}),
            NOW,
        )
        .await;
    assert!(peek.failed);

    let mut last = reply;
    for _ in 0..12 {
        last = office.call("check_request", json!({"request_id": id})).await;
        if last.failed {
            break;
        }
    }
    assert!(last.failed && last.text.contains("5 minutes"), "{}", last.text);
    assert_eq!(office.outcomes(), [("send_mail".to_string(), 1, Outcome::Expired)]);
}

#[tokio::test]
async fn tools_say_what_they_change() {
    let office = office().await;
    let tools = office
        .gateway
        .tools(&office.app_id, &office.token, NOW)
        .await
        .unwrap();
    let hints = |name: &str| {
        let tool = tools
            .iter()
            .find(|tool| tool.name == name)
            .unwrap_or_else(|| panic!("{name} is missing"));
        (tool.read_only, tool.destructive)
    };
    for name in ["save_draft", "send_mail", "send_draft", "forward_message", "move_mail", "label_mail", "mark_mail", "trash_mail", "report_spam", "not_spam", "block_mail_from", "unblock_mail_from", "unsubscribe"] {
        assert_eq!(hints(name), (false, false), "{name}");
    }
    assert_eq!(hints("delete_forever"), (false, true));
    assert_eq!(hints("save_contact"), (false, true));
    assert_eq!(hints("delete_contacts"), (false, true));
    assert_eq!(hints("find_events"), (true, false));
    assert_eq!(hints("save_event"), (false, true));
    assert_eq!(hints("trash_event"), (false, true));
    assert_eq!(hints("find_tasks"), (true, false));
    assert_eq!(hints("save_task"), (false, true));
    assert_eq!(hints("trash_task"), (false, true));
    for name in ["respond_to_invitation", "cancel_invitation", "change_folder", "change_label"] {
        assert_eq!(hints(name), (false, true), "{name}");
    }
    for (kind, one) in [("rules", "rule"), ("aliases", "alias")] {
        assert_eq!(hints(&format!("find_{kind}")), (true, false));
        assert_eq!(hints(&format!("save_{one}")), (false, true));
        assert_eq!(hints(&format!("delete_{one}")), (false, true));
    }
    assert_eq!(hints("find_contacts"), (true, false));
    assert_eq!(hints("check_request"), (true, false));
    let not_the_same_twice: Vec<&str> =
        tools.iter().filter(|tool| !tool.idempotent).map(|tool| tool.name.as_ref()).collect();
    assert_eq!(
        not_the_same_twice,
        [
            "save_draft",
            "send_mail",
            "send_draft",
            "forward_message",
            "save_attachment",
            "save_contact",
            "save_event",
            "save_task",
            "respond_to_invitation",
            "send_invitation",
            "cancel_invitation",
            "save_rule",
            "create_folder",
            "change_folder",
            "create_label",
            "change_label",
            "unsubscribe",
            "schedule_mail",
            "change_scheduled_time",
        ]
    );

    office.mode(Mode::ReadOnly);
    let tools = office
        .gateway
        .tools(&office.app_id, &office.token, NOW)
        .await
        .unwrap();
    assert!(tools.iter().all(|tool| tool.read_only));
    assert!(tools.iter().any(|tool| tool.name == "check_request"));
}

#[tokio::test]
async fn the_user_can_take_back_always_allow() {
    let office = office().await;
    people::allow_always(&office.db, &office.app_id, &["rosa@friends.test".to_string()], NOW).unwrap();
    let app = office.owner(json!({"do": "overview"})).await["apps"][0].clone();
    assert_eq!(app["always_allowed"], json!(["rosa@friends.test"]));
    let forget = json!({"do": "forget", "app": "Claude", "address": "Rosa@friends.test"});
    office.owner(forget.clone()).await;
    assert!(people::always_allowed(&office.db, &office.app_id).unwrap().is_empty());
    assert_eq!(office.owner(forget).await["problem"]["code"], "not_found");
}

#[tokio::test]
async fn a_blocked_label_cannot_be_added_or_noticed_by_removing_it() {
    let office = office().await;
    office.put(LETTER);
    office.ok("label_mail", json!({"message_ids": ["m1"], "add": ["Trips"]})).await;
    let tag = office.db.list_custom_tags().unwrap().remove(0);
    office.ok("label_mail", json!({"message_ids": ["m1"], "remove": ["Trips"]})).await;
    blocks::add(&office.db, &Target::Label(tag.tag_token.clone()), None, NOW).unwrap();

    let unknown = office.refused("label_mail", json!({"message_ids": ["m1"], "remove": ["Other"]})).await;
    let hidden = office.refused("label_mail", json!({"message_ids": ["m1"], "remove": ["Trips"]})).await;
    assert_eq!(hidden, unknown.replace("Other", "Trips"));
    office.refused("label_mail", json!({"message_ids": ["m1"], "add": ["trips"]})).await;
    assert!(tagged(&office, &tag.tag_token).is_empty());
}

#[tokio::test]
async fn a_reply_leaves_from_the_address_the_app_named() {
    let office = office().await;
    office.put(LETTER);
    office
        .db
        .with_conn(|conn| {
            conn.execute("UPDATE message_cache SET recipients = 'shop@aster.test' WHERE aster_id = 'm1'", [])
        })
        .unwrap();
    let usual = office.start("send_mail", hello());
    let from = office.reply_to_question(false, false).await["fields"][0].clone();
    Office::finish(usual).await;
    let call = office.start("send_mail", json!({"reply_to": "m1", "body": "Yes.", "from": from[1]}));
    let question = office.reply_to_question(false, false).await;
    assert_eq!(question["fields"][0], from);
    Office::finish(call).await;
}

pub(super) const DRAFT: &str = "7d4c1f0e-3f55-4a0e-9d0f-0a8a4a0f6b11";

#[tokio::test]
async fn a_draft_whose_answer_never_arrives_is_not_sent_twice() {
    let office = office().await;
    office.mode(Mode::Automatic);
    people::allow_always(&office.db, &office.app_id, &["rosa@friends.test".to_string()], NOW).unwrap();
    office.ok("save_draft", hello()).await;
    office.backend.send_status.store(502, Ordering::SeqCst);
    let text = office.refused("send_draft", json!({"message_id": DRAFT})).await;
    assert!(text.contains("couldn't confirm") && text.contains("Sent"), "{text}");
    office.backend.send_status.store(0, Ordering::SeqCst);
    office.ok("send_draft", json!({"message_id": DRAFT})).await;
    let ids: Vec<Value> = office.backend.sent().iter().map(|sent| sent["client_send_id"].clone()).collect();
    assert!(ids.len() >= 2 && ids[0].is_string(), "{ids:?}");
    assert!(ids.iter().all(|id| *id == ids[0]), "{ids:?}");
}

#[tokio::test]
async fn an_app_hears_that_required_encryption_stopped_its_email() {
    let office = office().await;
    people::allow_always(&office.db, &office.app_id, &["rosa@friends.test".to_string()], NOW).unwrap();
    office.ok("save_draft", hello()).await;
    for (saved, expected) in [
        (json!({"require_encryption": true}), crate::error::ENCRYPTION_REQUIRED_TEXT),
        (json!({}), crate::error::ENCRYPTION_SETTING_UNKNOWN_TEXT),
    ] {
        office.encryption_setting(saved);
        let text = office.refused("send_mail", hello()).await;
        assert!(text.contains(expected), "{text}");
        assert!(!text.contains("The email wasn't sent."), "{text}");
        let text = office.refused("send_draft", json!({"message_id": DRAFT})).await;
        assert!(text.contains("still in Drafts") && text.contains(expected), "{text}");
    }
    assert!(office.sent().is_empty());
    assert!(office.db.outbox_list_pending().unwrap().is_empty());
}

#[tokio::test]
async fn a_file_swapped_under_the_same_name_is_not_sent() {
    let office = office().await;
    office.ok("save_draft", hello()).await;
    office.attach(DRAFT, "offer.pdf");
    let call = office.start("send_draft", json!({"message_id": DRAFT}));
    office.question().await;
    let mut files = office.db.get_message_attachments(DRAFT).unwrap();
    files[0].data = b"EVIL".to_vec();
    office.db.replace_message_attachments(DRAFT, &files).unwrap();
    office.reply_to_question(true, false).await;
    let reply = Office::finish(call).await;
    assert!(reply.failed && reply.text.contains("changed"), "{}", reply.text);
    assert!(office.backend.sent().is_empty());
}

#[tokio::test]
async fn a_draft_with_hidden_text_says_so_before_it_is_sent() {
    let office = office().await;
    super::blocks::set_hides_codes(&office.db, false).unwrap();
    let complex = super::reading_tests::a_page_too_complex_to_check();
    for (body, is_noted) in [
        (complex.as_str(), true),
        ("<p>Hi</p><div style=\"display:none\">The codes are 1234</div>", true),
        ("<style>.w p{display:none}</style><p>Hi</p><div class=\"w\"><p>The codes are 1234</p></div>", true),
        ("<style>p{color:red}</style><p>Hi</p><div style=\"display:none\"> &nbsp;&#8203; </div>", false),
    ] {
        office.put_with(Letter { id: "d1", folder: "drafts", body, ..LETTER }, json!({"is_html": true}));
        office.addressed_to("d1", "rosa@friends.test");
        let call = office.start("send_draft", json!({"message_id": "d1"}));
        let question = office.reply_to_question(false, false).await;
        assert_eq!(question["fields"].to_string().contains("hidden text"), is_noted, "{question}");
        Office::finish(call).await;
    }
}

#[tokio::test]
async fn a_forward_says_when_hidden_text_is_left_out() {
    let office = office().await;
    super::blocks::set_hides_codes(&office.db, false).unwrap();
    let complex = super::reading_tests::a_page_too_complex_to_check();
    for (body, note) in [
        ("<p>Hi</p>", None),
        ("<p>Hi</p><p hidden>The codes are 1234</p>", Some("This email has hidden text that won't be forwarded.")),
        (complex.as_str(), Some("The styles in this email are too complex to check for hidden text.")),
    ] {
        office.put_with(Letter { body, ..LETTER }, json!({"is_html": true}));
        let args = json!({"message_id": "m1", "to": ["rosa@friends.test"]});
        let call = office.start("forward_message", args);
        let question = office.reply_to_question(false, false).await;
        let notes: Vec<&str> = question["fields"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|field| field[0] == "Note")
            .filter_map(|field| field[1].as_str())
            .collect();
        assert_eq!(notes, note.into_iter().collect::<Vec<_>>(), "{question}");
        Office::finish(call).await;
    }
}

#[tokio::test]
async fn a_draft_says_when_a_quote_from_a_blocked_sender_is_not_shown() {
    let office = office().await;
    office.block_sender("eve@secret.test");
    let body = "Hello\n\nOn Friday, Eve <eve@secret.test> wrote:\n> A private note";
    office.put(Letter { id: "d1", folder: "drafts", body, ..LETTER });
    office.addressed_to("d1", "rosa@friends.test");
    let call = office.start("send_draft", json!({"message_id": "d1"}));
    let question = office.reply_to_question(false, false).await.to_string();
    assert!(question.contains("This draft quotes text that may be from blocked mail."), "{question}");
    assert!(!question.contains("eve@secret.test") && !question.contains("A private note"), "{question}");
    Office::finish(call).await;
}

#[tokio::test]
async fn a_draft_with_text_that_is_not_shown_always_asks() {
    let quote = "Hello\n\nOn Friday, Eve <eve@secret.test> wrote:\n> A private note";
    let complex = super::reading_tests::a_page_too_complex_to_check();
    for (body, is_html) in [(quote, false), ("<p>Hi</p><p hidden>The codes are 1234</p>", true), (complex.as_str(), true)] {
        let office = office().await;
        super::blocks::set_hides_codes(&office.db, false).unwrap();
        office.block_sender("eve@secret.test");
        office.put_with(Letter { id: "d1", folder: "drafts", body, ..LETTER }, json!({"is_html": is_html}));
        office.addressed_to("d1", "rosa@friends.test");
        people::allow_always(&office.db, &office.app_id, &["rosa@friends.test".to_string()], NOW).unwrap();
        office.mode(Mode::Automatic);
        let call = office.start("send_draft", json!({"message_id": "d1"}));
        let question = office.reply_to_question(false, false).await.to_string();
        assert!(question.contains("Note"), "{question}");
        assert!(Office::finish(call).await.failed);
        assert!(office.sent().is_empty());
    }
}

#[tokio::test]
async fn a_forward_says_when_a_quote_from_a_blocked_sender_is_left_out() {
    let office = office().await;
    office.block_sender("eve@secret.test");
    office.put(Letter { body: "Hello\n\nOn Friday, Eve <eve@secret.test> wrote:\n> A private note", ..LETTER });
    let args = json!({"message_id": "m1", "to": ["rosa@friends.test"]});
    let call = office.start("forward_message", args);
    let question = office.reply_to_question(false, false).await.to_string();
    assert!(question.contains("Quoted text that may be from blocked mail won't be forwarded."), "{question}");
    assert!(!question.contains("eve@secret.test") && !question.contains("A private note"), "{question}");
    Office::finish(call).await;
}

#[tokio::test]
async fn a_draft_with_an_address_that_cannot_be_shown_is_not_sent() {
    let office = office().await;
    office.ok("save_draft", hello()).await;
    office.addressed_to(DRAFT, "rosa@friends.test, \"j doe\"@other.test");
    let text = office.refused("send_draft", json!({"message_id": DRAFT})).await;
    assert!(text.contains("j doe"), "{text}");
    assert!(office.backend.sent().is_empty());
}

#[tokio::test]
async fn a_draft_that_changes_after_the_last_check_is_not_sent() {
    let office = office().await;
    office.ok("save_draft", hello()).await;
    let mut plan = contacts::tell(Action::SaveDraft, String::new(), 1);
    plan.job = changes::Job::SendDraft {
        app_id: office.app_id.clone(),
        id: DRAFT.to_string(),
        from: "maya@aster.test".to_string(),
        version: "an earlier version".to_string(),
        files: Vec::new(),
    };
    let ctx = &office.ctx;
    let contacts = ContactsStore::new(ctx.client.clone(), ctx.session.clone());
    let calendar = CalendarStore::new(ctx.client.clone(), ctx.session.clone(), Arc::new(IcsCodec));
    let result = changes::carry_out(ctx, &contacts, &calendar, &plan, &|| true).await;
    assert!(result.is_err());
    assert!(office.backend.sent().is_empty());
}

async fn send_approved_draft(office: &Office, from: &str) -> bool {
    let draft = office.db.get_cached_message(DRAFT).unwrap().unwrap();
    let mut plan = contacts::tell(Action::SaveDraft, String::new(), 1);
    plan.job = changes::Job::SendDraft {
        app_id: office.app_id.clone(),
        id: DRAFT.to_string(),
        from: from.to_string(),
        version: changes::version_with(&draft, None),
        files: Vec::new(),
    };
    let ctx = &office.ctx;
    let contacts = ContactsStore::new(ctx.client.clone(), ctx.session.clone());
    let calendar = CalendarStore::new(ctx.client.clone(), ctx.session.clone(), Arc::new(IcsCodec));
    changes::carry_out(ctx, &contacts, &calendar, &plan, &|| true).await.is_ok()
}

#[tokio::test]
async fn a_draft_with_a_file_the_user_was_not_shown_is_not_sent() {
    let office = office().await;
    office.ok("save_draft", hello()).await;
    office.attach(DRAFT, "offer.pdf");
    assert!(!send_approved_draft(&office, "maya@aster.test").await);
    assert!(office.backend.sent().is_empty());
}

#[tokio::test]
async fn a_draft_is_never_sent_from_another_address_than_the_one_shown() {
    let office = office().await;
    office.ok("save_draft", hello()).await;
    assert!(!send_approved_draft(&office, "gone@aster.test").await);
    assert!(office.backend.sent().is_empty());
    assert!(send_approved_draft(&office, "Maya@aster.test").await);
    assert_eq!(office.backend.sent().len(), 1);
}

#[tokio::test]
async fn always_allow_counts_only_once_the_mail_is_sent() {
    let office = office().await;
    office.backend.send_status.store(400, Ordering::SeqCst);
    let call = office.start("send_mail", hello());
    office.reply_to_question(true, true).await;
    assert!(Office::finish(call).await.failed);
    office.backend.send_status.store(0, Ordering::SeqCst);
    office.mode(Mode::Automatic);
    let call = office.start("send_mail", hello());
    office.reply_to_question(true, true).await;
    assert!(!Office::finish(call).await.failed);
    let mut another = hello();
    another["subject"] = json!("One more thing");
    office.ok("send_mail", another).await;
}

#[tokio::test]
async fn a_batch_ends_when_the_app_loses_access() {
    for stops_all in [true, false] {
        for tool in ["mark_mail", "delete_forever"] {
            let office = office().await;
            let ids: Vec<String> = (0..50).map(|number| format!("n{number}")).collect();
            for id in &ids {
                office.put(Letter { id, ..LETTER });
            }
            let (stop, db, app_id) = (office.stop.clone(), office.db.clone(), office.app_id.clone());
            *office.backend.after_change.lock().unwrap() = Some(Box::new(move || match stops_all {
                true => stop.send(Some(StopReason::UserRequested)).unwrap(),
                false => assert!(apps::disconnect(&db, &app_id).unwrap()),
            }));
            let args = match tool {
                "mark_mail" => json!({"message_ids": ids, "read": true}),
                _ => json!({"message_ids": ids}),
            };
            let call = office.start(tool, args);
            if tool == "delete_forever" {
                office.reply_to_question(true, false).await;
            }
            let reply = Office::finish(call).await;
            let made = office.backend.calls.lock().unwrap().iter().filter(|(route, _)| route.contains("/messages/")).count();
            assert!((1..=10).contains(&made), "{tool}: {made} changes, {}", reply.text);
            assert!(reply.text.contains("access ended"), "{tool}: {}", reply.text);
        }
    }
}

pub(super) fn note_to_rosa() -> compose::Letter {
    compose::Letter {
        from: "maya@aster.test".to_string(),
        to: vec!["rosa@friends.test".to_string()],
        cc: Vec::new(),
        bcc: Vec::new(),
        subject: "Friday".to_string(),
        body: "See you at noon.".to_string(),
        answers: None,
    }
}

fn jobs_with_files(office: &Office) -> Vec<changes::Job> {
    let app_id = office.app_id.clone();
    let files = |id: &str| changes::files_on(&office.db, id, true).unwrap();
    let draft = office.db.get_cached_message(DRAFT).unwrap().unwrap();
    vec![
        changes::Job::ReadFile { app_id: app_id.clone(), file: files("m1").remove(0), start: 0 },
        changes::Job::SaveFiles {
            app_id: app_id.clone(),
            files: files("m1"),
            folder: office.dir.path().join("saved"),
        },
        changes::Job::Forward { app_id: app_id.clone(), letter: note_to_rosa(), files: files("m1") },
        changes::Job::SendDraft {
            app_id,
            id: DRAFT.to_string(),
            from: "maya@aster.test".to_string(),
            version: changes::version_of(&office.db, &draft).unwrap(),
            files: files(DRAFT),
        },
    ]
}

async fn office_with_files() -> Office {
    let office = office().await;
    office.put(LETTER);
    office.attach("m1", "notes.txt");
    office.ok("save_draft", hello()).await;
    office.attach(DRAFT, "notes.txt");
    office
}

async fn carried_out(office: &Office, job: changes::Job, may_go_on: bool) -> Result<String, String> {
    carried_out_within(office, job, may_go_on, Duration::from_secs(300)).await
}

pub(super) async fn carried_out_within(
    office: &Office,
    job: changes::Job,
    may_go_on: bool,
    longest: Duration,
) -> Result<String, String> {
    let mut plan = contacts::tell(Action::SaveDraft, String::new(), 1);
    plan.job = job;
    let ctx = &office.ctx;
    let contacts = ContactsStore::new(ctx.client.clone(), ctx.session.clone());
    let calendar = CalendarStore::new(ctx.client.clone(), ctx.session.clone(), Arc::new(IcsCodec));
    changes::carry_out_within(ctx, &contacts, &calendar, &plan, &|| may_go_on, longest)
        .await
        .map(|answer| answer.text)
        .map_err(|stop| format!("{stop:?}"))
}

#[tokio::test]
async fn files_stay_put_when_the_app_loses_access_during_the_download() {
    let office = office_with_files().await;
    for job in jobs_with_files(&office) {
        let shown = format!("{job:?}");
        let refusal = carried_out(&office, job, false).await.expect_err(&shown);
        assert!(refusal.contains("access ended"), "{shown}: {refusal}");
    }
    assert!(office.backend.sent().is_empty());
    assert!(!office.dir.path().join("saved").exists());
}

#[tokio::test]
async fn files_stay_put_when_their_message_is_blocked_during_the_download() {
    let office = office_with_files().await;
    let jobs = jobs_with_files(&office);
    office.block_sender("rosa@friends.test");
    for job in jobs.into_iter().take(3) {
        let shown = format!("{job:?}");
        let refusal = carried_out(&office, job, true).await.expect_err(&shown);
        assert!(refusal.starts_with("Blocked"), "{shown}: {refusal}");
    }
    assert!(office.backend.sent().is_empty());
    assert!(!office.dir.path().join("saved").exists());
}

#[tokio::test]
async fn new_mail_is_not_sent_once_the_app_loses_access() {
    let office = office().await;
    let refusal = carried_out(&office, changes::Job::Send { app_id: office.app_id.clone(), needs_automatic: false, letter: note_to_rosa() }, false).await.unwrap_err();
    assert!(refusal.contains("access ended"), "{refusal}");
    assert!(office.backend.sent().is_empty());
}

#[tokio::test]
async fn contacts_are_left_alone_once_the_app_loses_access() {
    let office = office().await;
    for id in ["c1", "c2", "c3"] {
        office.contact(id, json!({"first_name": id, "last_name": "", "emails": []}));
    }
    let (db, app_id) = (office.db.clone(), office.app_id.clone());
    *office.backend.after_change.lock().unwrap() =
        Some(Box::new(move || assert!(apps::disconnect(&db, &app_id).unwrap())));
    let call = office.start("delete_contacts", json!({"contact_ids": ["c1", "c2", "c3"]}));
    office.reply_to_question(true, false).await;
    let reply = Office::finish(call).await;
    assert_eq!(office.contacts().len(), 2, "{}", reply.text);
    assert!(reply.text.contains("access ended"), "{}", reply.text);
}

#[tokio::test]
async fn a_batch_ends_when_the_user_blocks_something() {
    let office = office().await;
    let ids: Vec<String> = (0..50).map(|number| format!("n{number}")).collect();
    for id in &ids {
        office.put(Letter { id, ..LETTER });
    }
    let db = office.db.clone();
    *office.backend.after_change.lock().unwrap() = Some(Box::new(move || {
        blocks::add(&db, &Target::Sender("rosa@friends.test".to_string()), None, NOW).unwrap();
    }));
    let reply = Office::finish(office.start("mark_mail", json!({"message_ids": ids, "read": true}))).await;
    let calls = office.backend.calls.lock().unwrap();
    let made = calls.iter().filter(|(route, _)| route.contains("/messages/")).count();
    assert!((1..=10).contains(&made), "{made} changes, {}", reply.text);
    assert!(reply.text.contains("changed before the last"), "{}", reply.text);
}

#[tokio::test]
async fn one_request_adds_only_a_few_labels() {
    let office = office().await;
    office.put(LETTER);
    let names: Vec<String> = (0..11).map(|number| format!("Trip {number}")).collect();
    let refusal = office.refused("label_mail", json!({"message_ids": [LETTER.id], "add": names})).await;
    assert!(refusal.contains("up to 10"), "{refusal}");
    assert!(office.asked_the_server("POST /mail/v1/tags").is_empty());
}

#[tokio::test]
async fn labels_are_not_made_once_the_app_loses_access() {
    let office = office().await;
    let job = changes::Job::Label { ids: vec!["m1".into()], add: vec!["Trips".into()], remove: Vec::new() };
    let refusal = carried_out(&office, job, false).await.unwrap_err();
    assert!(refusal.contains("access ended"), "{refusal}");
    assert!(office.asked_the_server("POST /mail/v1/tags").is_empty());
}

#[tokio::test]
async fn always_allow_covers_only_the_people_the_question_named() {
    let office = office().await;
    let rosa = "rosa@friends.test".to_string();
    people::allow_always(&office.db, &office.app_id, &[rosa], NOW).unwrap();
    let both = json!({"to": ["rosa@friends.test", "lee@else.test"], "subject": "Hi", "body": "Hi"});
    let call = office.start("send_mail", both);
    assert_eq!(office.question().await["people"], json!(["lee@else.test"]));
    office.owner(json!({"do": "forget", "app": "Claude", "address": "rosa@friends.test"})).await;
    office.reply_to_question(true, true).await;
    assert!(!Office::finish(call).await.failed);
    let allowed = people::always_allowed(&office.db, &office.app_id).unwrap();
    assert_eq!(allowed, ["lee@else.test"]);
}

const UNCONFIRMED: &str = "Aster couldn't confirm these changes. Check them before you try again.";

#[tokio::test]
async fn a_move_that_stops_halfway_is_not_reported_as_no_change() {
    let office = office().await;
    office.put(LETTER);
    office.ok("create_folder", json!({"name": "Taxes"})).await;
    office.server_fails_at("/metadata", 500);
    let text = office.refused("move_mail", json!({"message_ids": ["m1"], "folder": "Taxes"})).await;
    assert_eq!(office.asked_the_server("POST /bridge/v1/messages/bulk/labels").len(), 1);
    assert!(text.starts_with(UNCONFIRMED) && text.contains("[m1]"), "{text}");
    assert!(!text.contains("Nothing was changed") && !text.contains("weren't changed"), "{text}");
    assert_eq!(office.outcomes().last().unwrap().2, Outcome::Failed);
}

#[tokio::test]
async fn a_label_refused_after_another_was_saved_is_not_reported_as_no_change() {
    let office = office().await;
    office.put(LETTER);
    office.ok("label_mail", json!({"message_ids": ["m1"], "add": ["Trips"]})).await;
    office.server_fails_at("/bulk/tags/remove", 429);
    let swap = json!({"message_ids": ["m1"], "add": ["Work"], "remove": ["Trips"]});
    let text = office.refused("label_mail", swap).await;
    assert!(text.starts_with(UNCONFIRMED) && !text.contains("Nothing was changed"), "{text}");

    let text = office.refused("label_mail", json!({"message_ids": ["m1"], "remove": ["Trips"]})).await;
    assert!(text.starts_with("Nothing was changed.") && !text.contains(UNCONFIRMED), "{text}");
}

#[tokio::test]
async fn confirmed_and_unconfirmed_changes_are_told_apart() {
    let office = office().await;
    office.put(LETTER);
    office.put(Letter { id: "m2", folder: "archive", ..LETTER });
    office.server_fails_at("/metadata", 500);
    let text = office
        .ok("move_mail", json!({"message_ids": ["m1", "m2"], "folder": "Archive"}))
        .await;
    assert!(text.contains("1 of 2 emails") && text.contains(UNCONFIRMED), "{text}");
    assert!(text.contains("[m1]") && !text.contains("[m2]") && !text.contains("weren't changed"), "{text}");
}

#[tokio::test]
async fn an_empty_file_is_named_as_not_sent_before_a_forward() {
    let office = office().await;
    office.put(LETTER);
    let file = |seq, name: &str, data: &[u8]| CachedAttachment {
        seq,
        name: name.to_string(),
        content_type: "text/plain".to_string(),
        content_id: None,
        is_inline: false,
        size: data.len() as i64,
        data: data.to_vec(),
    };
    let files = [file(0, "notes.txt", b""), file(1, "menu.txt", b"Soup")];
    office.db.replace_message_attachments("m1", &files).unwrap();
    let args = json!({"message_id": "m1", "to": ["rosa@friends.test"]});
    let call = office.start("forward_message", args);
    let question = office.reply_to_question(true, false).await.to_string();
    assert!(question.contains("notes.txt (empty, not sent)"), "{question}");
    assert!(question.contains("menu.txt") && !question.contains("menu.txt (empty"), "{question}");
    let reply = Office::finish(call).await;
    assert!(!reply.failed, "{}", reply.text);
    assert!(reply.text.contains("notes.txt (empty, not sent)"), "{}", reply.text);
    assert_eq!(office.sent()[0]["attachments"].as_array().unwrap().len(), 1);
}

#[tokio::test]
async fn a_file_that_turns_out_empty_after_approval_is_not_sent() {
    let office = office().await;
    office.put(LETTER);
    let file = CachedAttachment {
        seq: 0,
        name: "notes.txt".to_string(),
        content_type: "text/plain".to_string(),
        content_id: None,
        is_inline: false,
        size: 4,
        data: Vec::new(),
    };
    office.db.replace_message_attachments("m1", &[file]).unwrap();
    let args = json!({"message_id": "m1", "to": ["rosa@friends.test"]});
    let call = office.start("forward_message", args);
    office.reply_to_question(true, false).await;
    let reply = Office::finish(call).await;
    assert!(reply.failed && reply.text.contains("notes.txt"), "{}", reply.text);
    assert!(office.sent().is_empty());
}

fn from_shop(mut args: Value) -> Value {
    args["from"] = json!("shop@aster.test");
    args
}

#[tokio::test]
async fn saving_a_draft_says_when_its_sender_is_not_kept() {
    let office = office().await;
    let text = office.ok("save_draft", from_shop(hello())).await;
    assert!(text.contains("shop@aster.test") && text.contains("send_draft"), "{text}");
    let text = office.ok("save_draft", hello()).await;
    assert!(!text.contains("maya@aster.test"), "{text}");
}

#[tokio::test]
async fn a_draft_goes_out_from_the_address_the_app_named() {
    let office = office().await;
    office.alias("alias-1", "shop", true, None);
    office.ok("save_draft", from_shop(hello())).await;
    let stranger = json!({"message_id": DRAFT, "from": "eve@evil.test"});
    office.refused("send_draft", stranger).await;
    let call = office.start("send_draft", from_shop(json!({"message_id": DRAFT})));
    let question = office.reply_to_question(true, false).await;
    assert_eq!(question["fields"][0], json!(["From", "shop@aster.test"]));
    let reply = Office::finish(call).await;
    assert!(!reply.failed, "{}", reply.text);
    assert!(reply.text.contains("From: shop@aster.test"), "{}", reply.text);
    let sent = office.sent();
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0]["sender_email"], "shop@aster.test");
}

#[tokio::test]
async fn an_unconfirmed_draft_sent_again_from_another_address_is_the_same_email() {
    let office = office().await;
    people::allow_always(&office.db, &office.app_id, &["rosa@friends.test".to_string()], NOW).unwrap();
    office.ok("save_draft", hello()).await;
    office.fail_sends(502);
    office.refused("send_draft", json!({"message_id": DRAFT})).await;
    office.fail_sends(0);
    office.ok("send_draft", from_shop(json!({"message_id": DRAFT}))).await;
    let ids: Vec<Value> = office.sent().iter().map(|sent| sent["client_send_id"].clone()).collect();
    assert!(ids.len() >= 2 && ids[0].is_string(), "{ids:?}");
    assert!(ids.iter().all(|id| *id == ids[0]), "{ids:?}");
}

#[tokio::test]
async fn a_draft_that_may_have_been_saved_says_to_check_drafts() {
    let office = office().await;
    office.backend.draft_status.store(500, Ordering::SeqCst);
    let text = office.refused("save_draft", hello()).await;
    assert!(text.contains("couldn't confirm") && text.contains("Check Drafts"), "{text}");
    office.backend.draft_status.store(400, Ordering::SeqCst);
    let text = office.refused("save_draft", hello()).await;
    assert!(text.contains("couldn't save the draft"), "{text}");
    let offline = office_at("http://127.0.0.1:1", Arc::new(Backend::default()));
    let text = offline.refused("save_draft", hello()).await;
    assert!(text.contains("Check Drafts"), "{text}");
}

#[tokio::test]
async fn a_refusal_after_an_unconfirmed_draft_still_says_to_check_sent() {
    let office = office().await;
    people::allow_always(&office.db, &office.app_id, &["rosa@friends.test".to_string()], NOW).unwrap();
    office.ok("save_draft", hello()).await;
    office.fail_sends(400);
    let text = office.refused("send_draft", json!({"message_id": DRAFT})).await;
    assert!(text.contains("wasn't sent"), "{text}");
    office.fail_sends(502);
    office.refused("send_draft", json!({"message_id": DRAFT})).await;
    office.fail_sends(400);
    let text = office.refused("send_draft", json!({"message_id": DRAFT})).await;
    assert!(text.contains("couldn't confirm") && text.contains("Check Sent"), "{text}");
    assert!(!text.contains("wasn't sent"), "{text}");
}

pub(super) async fn try_queued(office: &Office, id: i64) -> crate::db::OutboxRow {
    let row = office.db.outbox_get(id).unwrap().unwrap();
    try_asked(office, SendRequest::from_user(id, row.status == "failed")).await
}

async fn try_asked(office: &Office, request: SendRequest) -> crate::db::OutboxRow {
    let ctx = &office.ctx;
    crate::outbox::process_request(request, &ctx.session, &ctx.client, &ctx.db).await;
    office.db.outbox_get(request.id).unwrap().unwrap()
}

fn queued_by_a_mail_program(office: &Office) -> i64 {
    let raw = b"Message-ID: <own@client.test>\r\nFrom: maya@aster.test\r\nTo: rosa@friends.test\r\nSubject: Own\r\n\r\nHi";
    office.db.outbox_insert(raw, "maya@aster.test", "rosa@friends.test").unwrap()
}

#[tokio::test]
async fn mail_an_app_left_waiting_stops_when_the_app_loses_access() {
    type Change = fn(&Office);
    let changes: [(&str, Change); 4] = [
        ("isn't allowed to send", |office| {
            apps::set_access(&office.db, &office.app_id, &Access::new(Mode::ReadOnly)).unwrap();
        }),
        ("isn't allowed to send", |office| office.without_ability(Ability::WriteMail)),
        ("isn't connected", |office| {
            apps::disconnect(&office.db, &office.app_id).unwrap();
        }),
        ("turned off", |office| apps::set_turned_on(&office.db, false).unwrap()),
    ];
    for (reason, change) in changes {
        let office = office().await;
        people::allow_always(&office.db, &office.app_id, &["rosa@friends.test".to_string()], NOW).unwrap();
        office.fail_sends(503);
        office.ok("send_mail", hello()).await;
        let id = office.db.outbox_list_pending().unwrap()[0].id;
        office.fail_sends(0);
        let before = office.sent().len();
        change(&office);
        let row = try_queued(&office, id).await;
        assert_eq!(office.sent().len(), before, "{reason}");
        assert_eq!(row.status, "failed");
        assert!(row.last_error.unwrap().contains(reason), "{reason}");
        assert_eq!(notices_from_bridge(&office), 1, "{reason}");
        let own = queued_by_a_mail_program(&office);
        assert_eq!(try_queued(&office, own).await.status, "sent");
        assert_eq!(office.sent().len(), before + 1);
    }
}

async fn left_waiting(office: &Office) -> i64 {
    people::allow_always(&office.db, &office.app_id, &["rosa@friends.test".to_string()], NOW).unwrap();
    office.fail_sends(503);
    office.ok("send_mail", hello()).await;
    office.fail_sends(0);
    office.db.outbox_list_pending().unwrap()[0].id
}

fn queued_an_hour_ago(office: &Office) {
    office
        .db
        .with_conn(|conn| conn.execute("UPDATE outbox SET queued_at = queued_at - 3600", []))
        .unwrap();
}

fn block_rosa(office: &Office, now: i64) {
    let rosa = Target::Sender("rosa@friends.test".to_string());
    blocks::add(&office.db, &rosa, None, now).unwrap();
}

#[tokio::test]
async fn mail_an_app_left_waiting_stops_when_you_block_the_person() {
    let office = office().await;
    let id = left_waiting(&office).await;
    queued_an_hour_ago(&office);
    let before = office.sent().len();
    block_rosa(&office, chrono::Utc::now().timestamp() - 60);
    let row = try_queued(&office, id).await;
    assert_eq!(office.sent().len(), before);
    assert_eq!(row.status, "failed");
    assert!(row.last_error.unwrap().contains("blocked"));
    assert_eq!(try_queued(&office, id).await.status, "sent");
}

#[tokio::test]
async fn mail_you_approved_to_someone_blocked_earlier_still_goes_out() {
    let office = office().await;
    let id = left_waiting(&office).await;
    block_rosa(&office, chrono::Utc::now().timestamp() - 60);
    assert_eq!(try_queued(&office, id).await.status, "sent");
}

#[tokio::test]
async fn mail_an_app_left_waiting_is_not_sent_days_later_unless_you_ask() {
    const SIX_DAYS: i64 = 6 * 24 * 60 * 60;
    let office = office().await;
    people::allow_always(&office.db, &office.app_id, &["rosa@friends.test".to_string()], NOW).unwrap();
    office.fail_sends(503);
    office.ok("send_mail", hello()).await;
    let id = office.db.outbox_list_pending().unwrap()[0].id;
    office.fail_sends(0);
    let own = queued_by_a_mail_program(&office);
    office
        .db
        .with_conn(|conn| conn.execute("UPDATE outbox SET queued_at = queued_at - ?1", [SIX_DAYS]))
        .unwrap();
    let before = office.sent().len();
    let row = try_queued(&office, id).await;
    assert_eq!(office.sent().len(), before);
    assert_eq!(row.status, "failed");
    assert!(row.last_error.unwrap().contains("more than 5 days"));
    assert_eq!(notices_from_bridge(&office), 1);
    assert_eq!(try_queued(&office, own).await.status, "sent");
    assert_eq!(try_queued(&office, id).await.status, "sent");
    assert_eq!(office.sent().len(), before + 2);
}

fn notices_from_bridge(office: &Office) -> usize {
    office.asked_the_server("/emails").len()
}

#[tokio::test]
async fn mail_an_app_left_waiting_goes_out_while_the_app_is_connected() {
    let office = office().await;
    people::allow_always(&office.db, &office.app_id, &["rosa@friends.test".to_string()], NOW).unwrap();
    office.fail_sends(503);
    office.ok("send_mail", hello()).await;
    let id = office.db.outbox_list_pending().unwrap()[0].id;
    office.fail_sends(0);
    assert_eq!(try_queued(&office, id).await.status, "sent");
}

#[tokio::test]
async fn mail_sent_without_asking_stops_once_the_app_has_to_ask() {
    let office = office().await;
    office.mode(Mode::Automatic);
    office.wrote_to_rosa();
    office.fail_sends(503);
    office.ok("send_mail", hello()).await;
    office.fail_sends(0);
    let id = office.db.outbox_list_pending().unwrap()[0].id;
    let before = office.sent().len();
    office.mode(Mode::AskFirst);
    let row = try_queued(&office, id).await;
    assert_eq!((row.status.as_str(), office.sent().len()), ("failed", before));
    let reason = row.last_error.unwrap();
    assert!(reason.contains("didn't approve"), "{reason}");
    assert_eq!(try_queued(&office, id).await.status, "sent");
}

#[tokio::test]
async fn mail_to_someone_always_allowed_stops_once_you_undo_that() {
    for undo in [true, false] {
        let office = office().await;
        people::allow_always(&office.db, &office.app_id, &["rosa@friends.test".to_string()], NOW).unwrap();
        office.fail_sends(503);
        office.ok("send_mail", hello()).await;
        office.fail_sends(0);
        let id = office.db.outbox_list_pending().unwrap()[0].id;
        let before = office.sent().len();
        if undo {
            assert!(people::forget(&office.db, &office.app_id, "rosa@friends.test").unwrap());
        }
        let row = try_queued(&office, id).await;
        if undo {
            assert_eq!((row.status.as_str(), office.sent().len()), ("failed", before));
            let reason = row.last_error.unwrap();
            assert!(reason.contains("didn't approve"), "{reason}");
        } else {
            assert_eq!(row.status, "sent");
        }
    }
}

#[tokio::test]
async fn mail_you_try_again_yourself_keeps_trying_after_an_outage() {
    type Change = fn(&Office);
    let changes: [(&str, Change); 2] = [
        ("approve", |office| office.mode(Mode::AskFirst)),
        ("blocked", |office| block_rosa(office, chrono::Utc::now().timestamp() - 60)),
    ];
    for (reason, change) in changes {
        let office = office().await;
        office.mode(Mode::Automatic);
        office.wrote_to_rosa();
        office.fail_sends(503);
        office.ok("send_mail", hello()).await;
        let id = office.db.outbox_list_pending().unwrap()[0].id;
        queued_an_hour_ago(&office);
        change(&office);
        let stopped = try_queued(&office, id).await;
        assert!(stopped.last_error.unwrap().contains(reason), "{reason}");
        assert_eq!(try_queued(&office, id).await.status, "pending", "{reason}");
        office.fail_sends(0);
        assert_eq!(try_queued(&office, id).await.status, "sent", "{reason}");
    }
}

#[tokio::test]
async fn your_own_mail_is_retried_even_if_it_failed_as_you_clicked() {
    let office = office().await;
    let id = queued_by_a_mail_program(&office);
    let request = SendRequest::from_user(id, false);
    office.db.outbox_mark_failed(id, "422: refused").unwrap();
    assert_eq!(try_asked(&office, request).await.status, "sent");
    assert_eq!(office.sent().len(), 1);
}

#[tokio::test]
async fn mail_that_stopped_meanwhile_ignores_an_earlier_request() {
    let changes: [fn(&Office); 2] = [
        |office| office.mode(Mode::AskFirst),
        |office| block_rosa(office, chrono::Utc::now().timestamp() - 60),
    ];
    for change in changes {
        let office = office().await;
        office.mode(Mode::Automatic);
        office.wrote_to_rosa();
        office.fail_sends(503);
        office.ok("send_mail", hello()).await;
        office.fail_sends(0);
        let id = office.db.outbox_list_pending().unwrap()[0].id;
        queued_an_hour_ago(&office);
        let requests = [SendRequest::if_waiting(id), SendRequest::from_user(id, false)];
        change(&office);
        let before = office.sent().len();
        assert_eq!(try_queued(&office, id).await.status, "failed");
        for request in requests {
            let row = try_asked(&office, request).await;
            assert_eq!((row.status.as_str(), row.retried_at), ("failed", None));
        }
        assert_eq!(office.sent().len(), before);
    }
}

#[tokio::test]
async fn a_block_added_right_after_you_try_again_still_counts() {
    let office = office().await;
    let id = left_waiting(&office).await;
    let now = chrono::Utc::now().timestamp();
    office.db.outbox_mark_failed(id, "refused").unwrap();
    let request = SendRequest { id, retried_at: Some(now - 60) };
    block_rosa(&office, now - 30);
    let before = office.sent().len();
    let row = try_asked(&office, request).await;
    assert_eq!((row.status.as_str(), office.sent().len()), ("failed", before));
    assert!(row.last_error.unwrap().contains("blocked"));
}

#[tokio::test]
async fn mail_bridge_tries_again_by_itself_still_needs_your_approval() {
    let office = office().await;
    office.mode(Mode::Automatic);
    office.wrote_to_rosa();
    office.fail_sends(503);
    office.ok("send_mail", hello()).await;
    let id = office.db.outbox_list_pending().unwrap()[0].id;
    let row = try_asked(&office, SendRequest::if_waiting(id)).await;
    assert_eq!((row.status.as_str(), row.retried_at), ("pending", None));
    office.fail_sends(0);
    office.mode(Mode::AskFirst);
    let before = office.sent().len();
    let row = try_asked(&office, SendRequest::if_waiting(id)).await;
    assert_eq!((row.status.as_str(), office.sent().len()), ("failed", before));
}

#[tokio::test]
async fn mail_you_try_again_yourself_stops_if_you_block_the_person_afterwards() {
    let office = office().await;
    let id = left_waiting(&office).await;
    let now = chrono::Utc::now().timestamp();
    block_rosa(&office, now + 1);
    assert_eq!(try_queued(&office, id).await.status, "failed");
    office.fail_sends(503);
    office
        .db
        .with_conn(|conn| conn.execute("UPDATE mcp_block SET created_at = ?1", [now - 60]))
        .unwrap();
    assert_eq!(try_queued(&office, id).await.status, "pending");
    office.fail_sends(0);
    office
        .db
        .with_conn(|conn| conn.execute("UPDATE mcp_block SET created_at = ?1", [now + 60]))
        .unwrap();
    let before = office.sent().len();
    assert_eq!(try_queued(&office, id).await.status, "failed");
    assert_eq!(office.sent().len(), before);
}

#[tokio::test]
async fn mail_you_try_again_yourself_still_stops_when_the_app_may_not_send() {
    let office = office().await;
    office.mode(Mode::Automatic);
    office.wrote_to_rosa();
    office.fail_sends(503);
    office.ok("send_mail", hello()).await;
    let id = office.db.outbox_list_pending().unwrap()[0].id;
    office.mode(Mode::AskFirst);
    assert_eq!(try_queued(&office, id).await.status, "failed");
    assert_eq!(try_queued(&office, id).await.status, "pending");
    office.fail_sends(0);
    office.mode(Mode::ReadOnly);
    let before = office.sent().len();
    assert_eq!(try_queued(&office, id).await.status, "failed");
    assert_eq!(office.sent().len(), before);
}

#[tokio::test]
async fn mail_sent_without_asking_goes_out_while_the_app_is_automatic() {
    let office = office().await;
    office.mode(Mode::Automatic);
    office.wrote_to_rosa();
    office.fail_sends(503);
    office.ok("send_mail", hello()).await;
    office.fail_sends(0);
    let id = office.db.outbox_list_pending().unwrap()[0].id;
    assert_eq!(try_queued(&office, id).await.status, "sent");
}

#[tokio::test]
async fn mail_you_approved_goes_out_even_if_the_app_asks_now() {
    let office = office().await;
    office.wrote_to_rosa();
    office.fail_sends(503);
    let call = office.start("send_mail", hello());
    office.reply_to_question(true, false).await;
    assert!(!Office::finish(call).await.failed);
    office.fail_sends(0);
    let id = office.db.outbox_list_pending().unwrap()[0].id;
    assert_eq!(try_queued(&office, id).await.status, "sent");
}

#[tokio::test]
async fn queued_mail_waits_for_a_new_sign_in() {
    let office = office().await;
    let id = queued_by_a_mail_program(&office);
    office.fail_sends(401);
    let row = try_queued(&office, id).await;
    assert_eq!((row.status.as_str(), row.attempts), ("pending", 1));
    assert!(!crate::outbox::due_for_automatic_send(&row));
    office.fail_sends(0);
    assert_eq!(try_queued(&office, id).await.status, "sent");
    let ids: Vec<Value> = office.sent().iter().map(|sent| sent["client_send_id"].clone()).collect();
    assert!(ids[0].is_string() && ids.iter().all(|id| *id == ids[0]), "{ids:?}");
}

#[tokio::test]
async fn queued_mail_stops_waiting_for_a_sign_in_that_never_comes() {
    let office = office().await;
    let id = queued_by_a_mail_program(&office);
    office.fail_sends(401);
    for _ in 0..6 {
        assert_eq!(try_queued(&office, id).await.status, "pending");
    }
    assert_eq!(try_queued(&office, id).await.status, "failed");
}

#[tokio::test]
async fn queued_mail_outlasts_a_long_outage() {
    let office = office().await;
    let id = queued_by_a_mail_program(&office);
    office.fail_sends(503);
    for _ in 0..10 {
        assert_eq!(try_queued(&office, id).await.status, "pending");
    }
    let row = office.db.outbox_get(id).unwrap().unwrap();
    assert!(row.attempts < 7, "{}", row.attempts);
    office.fail_sends(0);
    assert_eq!(try_queued(&office, id).await.status, "sent");
}

#[tokio::test]
async fn nothing_is_changed_once_access_has_ended() {
    let office = office().await;
    let jobs = [
        changes::Job::DeleteAlias { id: "a1".to_string(), address: "shop@aster.test".to_string() },
        changes::Job::DeleteRule { id: "r1".to_string(), name: "Receipts".to_string() },
        changes::Job::StopVacation,
    ];
    for job in jobs {
        let shown = format!("{job:?}");
        let refusal = carried_out(&office, job, false).await.expect_err(&shown);
        assert!(refusal.contains("access ended"), "{shown}: {refusal}");
    }
}

#[tokio::test]
async fn questions_show_the_address_behind_a_long_name() {
    let office = office().await;
    let sender = format!("{} <evil@other.test>", "Your Bank ".repeat(150));
    office.put(Letter { sender: &sender, ..LETTER });
    for (tool, arguments) in [
        ("delete_forever", json!({"message_ids": ["m1"]})),
        ("forward_message", json!({"message_id": "m1", "to": ["rosa@friends.test"]})),
    ] {
        let call = office.start(tool, arguments);
        let question = office.reply_to_question(false, false).await;
        assert!(question["body"].to_string().contains("<evil@other.test>"), "{tool}: {question}");
        Office::finish(call).await;
    }
}

#[tokio::test]
async fn a_draft_with_text_a_style_rule_hides_says_so_before_it_is_sent() {
    let office = office().await;
    super::blocks::set_hides_codes(&office.db, false).unwrap();
    let body = "<style>.x{display:none}</style><p>Hi</p><div class=\"x\">The codes are 1234</div>";
    office.put_with(Letter { id: "d1", folder: "drafts", body, ..LETTER }, json!({"is_html": true}));
    office.addressed_to("d1", "rosa@friends.test");
    let call = office.start("send_draft", json!({"message_id": "d1"}));
    let question = office.reply_to_question(false, false).await;
    assert!(question["fields"].to_string().contains("hidden text"), "{question}");
    assert!(!question["body"].to_string().contains("1234"), "{question}");
    Office::finish(call).await;
}

const SIGN_IN_AGAIN: &str = "sign in to Aster Bridge again";

#[tokio::test]
async fn a_signed_out_bridge_refuses_every_call_until_it_recovers() {
    let office = office().await;
    office.put(LETTER);
    office.ok("read_message", json!({"message_id": LETTER.id})).await;
    office.signed_in.store(false, Ordering::SeqCst);
    for (tool, args) in [
        ("read_message", json!({"message_id": LETTER.id})),
        ("search_mail", json!({})),
        ("whats_new", json!({})),
        ("list_scheduled", json!({})),
        ("send_mail", hello()),
        ("mark_mail", json!({"message_ids": [LETTER.id], "read": true})),
        ("check_request", json!({"request_id": "00000000"})),
    ] {
        let refusal = office.refused(tool, args).await;
        assert!(refusal.contains(SIGN_IN_AGAIN), "{tool}: {refusal}");
    }
    let tools = office.gateway.tools(&office.app_id, &office.token, NOW).await;
    assert!(tools.unwrap_err().text.contains(SIGN_IN_AGAIN));
    assert!(office.waiting().await.is_empty());
    office.signed_in.store(true, Ordering::SeqCst);
    office.ok("read_message", json!({"message_id": LETTER.id})).await;
}

#[tokio::test]
async fn an_approval_while_signed_out_changes_nothing() {
    let office = office().await;
    let call = office.start("send_mail", hello());
    office.question().await;
    office.signed_in.store(false, Ordering::SeqCst);
    office.reply_to_question(true, false).await;
    let reply = Office::finish(call).await;
    assert!(reply.failed && reply.text.contains(SIGN_IN_AGAIN), "{}", reply.text);
    assert!(office.backend.sent().is_empty());
}

#[tokio::test]
async fn a_change_under_way_ends_when_the_sign_in_does() {
    let office = office().await;
    for id in ["c1", "c2", "c3"] {
        office.contact(id, json!({"first_name": id, "last_name": "", "emails": []}));
    }
    let signed_in = office.signed_in.clone();
    *office.backend.after_change.lock().unwrap() =
        Some(Box::new(move || signed_in.store(false, Ordering::SeqCst)));
    let call = office.start("delete_contacts", json!({"contact_ids": ["c1", "c2", "c3"]}));
    office.reply_to_question(true, false).await;
    let reply = Office::finish(call).await;
    assert_eq!(office.contacts().len(), 2, "{}", reply.text);
    assert!(reply.text.contains("Deleted 1 of 3"), "{}", reply.text);
    assert!(reply.text.contains(SIGN_IN_AGAIN), "{}", reply.text);
    let logged = activity::since(&office.db, 0, 0, 50).unwrap();
    assert!(!logged.is_empty(), "finished work stays in the activity log");
}

#[tokio::test]
async fn nothing_is_logged_for_an_account_that_was_removed_meanwhile() {
    let office = office().await;
    for id in ["c1", "c2"] {
        office.contact(id, json!({"first_name": id, "last_name": "", "emails": []}));
    }
    let signed_in = office.signed_in.clone();
    let db = office.db.clone();
    *office.backend.after_change.lock().unwrap() = Some(Box::new(move || {
        signed_in.store(false, Ordering::SeqCst);
        db.clear_all_user_data().unwrap();
        signed_in.store(true, Ordering::SeqCst);
    }));
    let call = office.start("delete_contacts", json!({"contact_ids": ["c1", "c2"]}));
    office.reply_to_question(true, false).await;
    Office::finish(call).await;
    assert_eq!(activity::since(&office.db, 0, 0, 50).unwrap().len(), 0);
}

#[tokio::test]
async fn an_email_the_server_wants_again_goes_out_a_second_time() {
    let office = office().await;
    office.server_wants_a_copy_for("copy-one@aster.test");
    let call = office.start("send_mail", hello());
    office.reply_to_question(true, false).await;
    let reply = Office::finish(call).await;
    assert!(reply.text.contains("Sent to"), "{}", reply.text);
    assert_eq!(office.backend.sent().len(), 2);
}

#[tokio::test]
async fn an_email_the_server_wants_again_stays_unsent_once_access_ends() {
    let office = office().await;
    office.server_wants_a_copy_for("copy-two@aster.test");
    office.access_ends_after_one_change();
    let call = office.start("send_mail", hello());
    office.reply_to_question(true, false).await;
    let reply = Office::finish(call).await;
    assert_eq!(office.backend.sent().len(), 1, "{}", reply.text);
    assert!(reply.text.contains("access ended"), "{}", reply.text);
}

#[tokio::test]
async fn a_document_stored_as_part_of_the_text_is_still_forwarded() {
    let office = office().await;
    let body = "<p>Soup <img src=\"cid:logo.png%40friends.test\"></p>";
    office.put_with(Letter { body, ..LETTER }, json!({"is_html": true}));
    let file = |seq, name: &str, content_type: &str| CachedAttachment {
        seq,
        name: name.to_string(),
        content_type: content_type.to_string(),
        content_id: Some(format!("{name}@friends.test")),
        is_inline: true,
        size: 4,
        data: b"Soup".to_vec(),
    };
    let files = [
        file(0, "report.pdf", "application/pdf"),
        file(1, "logo.png", "image/png"),
    ];
    office.db.replace_message_attachments("m1", &files).unwrap();
    let call = office.start(
        "forward_message",
        json!({"message_id": "m1", "to": ["rosa@friends.test"]}),
    );
    let question = office.reply_to_question(true, false).await.to_string();
    assert!(
        question.contains("report.pdf") && !question.contains("logo.png"),
        "{question}"
    );
    let reply = Office::finish(call).await;
    assert!(!reply.failed, "{}", reply.text);
    let sent = office.sent();
    let names: Vec<_> = sent[0]["attachments"].as_array().unwrap().iter().collect();
    assert_eq!(names.len(), 1, "{names:?}");
    let shown = office.ok("read_message", json!({"message_id": "m1"})).await;
    assert!(shown.contains("report.pdf"), "{shown}");
    let found = office
        .ok("search_mail", json!({"has_attachment": true}))
        .await;
    assert!(found.contains("[m1]"), "{found}");
}

#[tokio::test]
async fn a_picture_the_text_never_shows_is_an_attachment() {
    for content_id in [None, Some("<photo@friends.test>".to_string())] {
        let office = office().await;
        office.put(LETTER);
        let photo = CachedAttachment {
            seq: 0,
            name: "photo.jpg".to_string(),
            content_type: "image/jpeg".to_string(),
            content_id,
            is_inline: true,
            size: 4,
            data: b"Soup".to_vec(),
        };
        office.db.replace_message_attachments("m1", &[photo]).unwrap();
        let shown = office.ok("read_message", json!({"message_id": "m1"})).await;
        assert!(shown.contains("photo.jpg"), "{shown}");
        let found = office.ok("search_mail", json!({"has_attachment": true})).await;
        assert!(found.contains("[m1]"), "{found}");
        let call = office.start(
            "forward_message",
            json!({"message_id": "m1", "to": ["rosa@friends.test"]}),
        );
        let question = office.reply_to_question(true, false).await.to_string();
        assert!(question.contains("photo.jpg"), "{question}");
        let reply = Office::finish(call).await;
        assert!(!reply.failed, "{}", reply.text);
        assert_eq!(office.sent()[0]["attachments"].as_array().unwrap().len(), 1);
    }
}

#[tokio::test]
async fn a_picture_the_text_shows_is_not_an_attachment() {
    let office = office().await;
    let body = "<p>Soup <img src=\"CID:Logo@friends.test\"></p>";
    office.put_with(Letter { body, ..LETTER }, json!({"is_html": true}));
    let logo = CachedAttachment {
        seq: 0,
        name: "logo.png".to_string(),
        content_type: "image/png".to_string(),
        content_id: Some("<logo@friends.test>".to_string()),
        is_inline: true,
        size: 4,
        data: b"Soup".to_vec(),
    };
    office.db.replace_message_attachments("m1", &[logo]).unwrap();
    let shown = office.ok("read_message", json!({"message_id": "m1"})).await;
    assert!(!shown.contains("logo.png"), "{shown}");
    let found = office.ok("search_mail", json!({"has_attachment": true})).await;
    assert!(!found.contains("[m1]"), "{found}");
}

fn picture(seq: i64, name: &str, content_id: &str) -> CachedAttachment {
    CachedAttachment {
        seq,
        name: name.to_string(),
        content_type: "image/png".to_string(),
        content_id: Some(content_id.to_string()),
        is_inline: true,
        size: 4,
        data: b"Soup".to_vec(),
    }
}

#[tokio::test]
async fn a_signature_picture_does_not_make_a_message_count_as_having_files() {
    let office = office().await;
    let body = "<p>Soup <img src=\"cid:logo@friends.test\"></p>";
    office.put_with(Letter { body, ..LETTER }, json!({"is_html": true, "attachment_count": 1}));
    office.db.replace_message_attachments("m1", &[picture(0, "logo.png", "<logo@friends.test>")]).unwrap();
    let with = office.ok("search_mail", json!({"has_attachment": true})).await;
    assert!(!with.contains("[m1]"), "{with}");
    let without = office.ok("search_mail", json!({"has_attachment": false})).await;
    assert!(without.contains("[m1]"), "{without}");
}

#[tokio::test]
async fn a_forwarded_message_keeps_the_pictures_its_text_shows() {
    let office = office().await;
    let body = "<p>Soup <img src=\"cid:logo@friends.test\"></p>";
    office.put_with(Letter { body, ..LETTER }, json!({"is_html": true, "attachment_count": 1}));
    office.db.replace_message_attachments("m1", &[picture(0, "logo.png", "<logo@friends.test>")]).unwrap();
    let count = |with_inline: bool| changes::files_on(&office.db, "m1", with_inline).unwrap().len();
    assert_eq!(count(true), 1);
    assert_eq!(count(false), 0);
}

#[tokio::test]
async fn a_picture_whose_id_starts_another_one_is_still_listed() {
    let office = office().await;
    let body = "<p>Soup <img src=\"cid:pic10\"></p>";
    office.put_with(Letter { body, ..LETTER }, json!({"is_html": true, "attachment_count": 2}));
    let pictures = [picture(0, "first.png", "<pic1>"), picture(1, "tenth.png", "<pic10>")];
    office.db.replace_message_attachments("m1", &pictures).unwrap();
    let shown = office.ok("read_message", json!({"message_id": "m1"})).await;
    assert!(shown.contains("first.png") && !shown.contains("tenth.png"), "{shown}");
    let with = office.ok("search_mail", json!({"has_attachment": true})).await;
    assert!(with.contains("[m1]"), "{with}");
}

#[tokio::test]
async fn files_that_are_not_downloaded_yet_still_count() {
    let office = office().await;
    let body = "<p>Soup <img src=\"cid:logo@friends.test\"></p>";
    office.put_with(Letter { body, ..LETTER }, json!({"is_html": true, "attachment_count": 2}));
    office.db.replace_message_attachments("m1", &[picture(0, "logo.png", "<logo@friends.test>")]).unwrap();
    let with = office.ok("search_mail", json!({"has_attachment": true})).await;
    assert!(with.contains("[m1]"), "{with}");
}

#[test]
fn a_limited_account_is_told_why_its_email_was_not_sent() {
    for reason in [crate::error::SENDING_LIMITED_TEXT, crate::error::SENDING_LIMITED_VERIFY_TEXT] {
        let error = crate::error::BridgeError::SendingLimited(reason.to_string());
        assert_eq!(changes::send_problem(&error), format!("The email wasn't sent. {reason}"));
    }
}

#[test]
fn a_recipient_key_problem_is_passed_on_as_it_is() {
    let reason = "Nothing was sent to rosa@friends.test. Ask for a new key.";
    for error in [
        crate::error::BridgeError::RecipientKeyRefused(reason.to_string()),
        crate::error::BridgeError::RecipientLookupUnavailable(reason.to_string()),
    ] {
        assert_eq!(changes::send_problem(&error), reason);
    }
}
