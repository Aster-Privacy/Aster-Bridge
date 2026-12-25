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
use crate::api_client::{ApiClient, CreateTagBody, UpdateTagBody};
use crate::db::{CustomTag, Database};
use crate::error::BridgeError;

pub const MAX_CREATED_PER_COMMAND: usize = 10;
pub const MAX_MIGRATION_ATTEMPTS: u32 = 5;

const MIGRATION_STATE_KEY: &str = "local_keyword_migration_v3";
const MIGRATION_DONE: &str = "done";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TagOpError {
    Locked,
    Invalid(String),
    AlreadyExists,
    NotFound,
    LimitReached,
    TooManyNew,
    Busy,
    ParentRejected,
    Server(String),
}

impl TagOpError {
    pub fn is_limit(&self) -> bool {
        matches!(self, TagOpError::LimitReached | TagOpError::TooManyNew)
    }

    pub fn imap_response(&self) -> &'static str {
        match self {
            TagOpError::LimitReached => "[LIMIT] Label limit reached",
            TagOpError::TooManyNew => "[LIMIT] Too many new labels in one command",
            _ => "[UNAVAILABLE] Labels could not be saved, try again later",
        }
    }
}

#[derive(Debug, Default)]
pub struct KeywordOutcome {
    pub changed: Vec<String>,
    pub failed: Vec<String>,
    pub unmapped: Vec<String>,
    pub error: Option<TagOpError>,
}

impl KeywordOutcome {
    fn fail(&mut self, keyword: &str, error: TagOpError) {
        if !self.failed.iter().any(|known| known == keyword) {
            self.failed.push(keyword.to_string());
        }
        let replace = match &self.error {
            None => true,
            Some(current) => !current.is_limit() && error.is_limit(),
        };
        if replace {
            self.error = Some(error);
        }
    }
}

fn server_error(action: &str, e: &BridgeError) -> TagOpError {
    tracing::warn!("could not {}: {}", action, e);
    if matches!(e, BridgeError::PlanLimit(_)) {
        TagOpError::LimitReached
    } else if crate::imap::append::is_rate_limited(e) {
        TagOpError::Busy
    } else {
        TagOpError::Server(action.to_string())
    }
}

fn clean_name(name: &str) -> Result<String, TagOpError> {
    let trimmed = name.trim();
    crate::tags::validate_name(trimmed).map_err(|msg| TagOpError::Invalid(msg.to_string()))?;
    Ok(trimmed.to_string())
}

fn find_by_name<'a>(tags: &'a [CustomTag], name: &str) -> Option<&'a CustomTag> {
    let wanted = name.to_lowercase();
    tags.iter()
        .find(|tag| {
            tag.keyword
                .as_deref()
                .and_then(crate::tags::keyword_text)
                .is_some_and(|text| text.to_lowercase() == wanted)
        })
        .or_else(|| {
            tags.iter()
                .find(|tag| tag.keyword.is_none() && tag.name.to_lowercase() == wanted)
        })
}

fn store(db: &Database, mut tag: CustomTag, path: Option<&str>) -> Result<CustomTag, TagOpError> {
    tag.keyword = path
        .and_then(crate::tags::keyword_for_name)
        .or_else(|| crate::tags::keyword_for_name(&tag.name));
    db.upsert_custom_tag(&tag).map_err(TagOpError::Server)?;
    Ok(tag)
}

fn is_parent_rejection(e: &BridgeError) -> bool {
    matches!(e, BridgeError::Api(text) if text.contains("TAG_PARENT_"))
}

fn nested_target(tags: &[CustomTag], path: &str) -> Option<(String, String, String)> {
    let (parent_path, leaf) = path.rsplit_once(crate::tags::PATH_SEPARATOR)?;
    if leaf.trim() != leaf || crate::tags::validate_name(leaf).is_err() {
        return None;
    }
    let wanted = parent_path.to_lowercase();
    let (parent, parent_text) = tags.iter().find_map(|tag| {
        let text = tag.keyword.as_deref().and_then(crate::tags::keyword_text)?;
        (text.to_lowercase() == wanted).then_some((tag, text))
    })?;
    let stored_path = format!("{}{}{}", parent_text, crate::tags::PATH_SEPARATOR, leaf);
    Some((parent.tag_token.clone(), leaf.to_string(), stored_path))
}

fn sealed(text: Option<&str>, identity_key: &str) -> Result<Option<(String, String)>, TagOpError> {
    text.map(|text| crate::crypto::tag::encrypt_tag_name(text, identity_key))
        .transpose()
        .map_err(|e| server_error("encrypt the label", &e))
}

async fn create(
    db: &Database,
    client: &ApiClient,
    access_token: &str,
    identity_key: &str,
    name: &str,
    parent: Option<(&str, &str)>,
    color: Option<&str>,
) -> Result<CustomTag, TagOpError> {
    let name = clean_name(name)?;
    let (encrypted_name, name_nonce) = crate::crypto::tag::encrypt_tag_name(&name, identity_key)
        .map_err(|e| server_error("encrypt the label name", &e))?;
    let color = sealed(color, identity_key)?;
    let tag_token = crate::crypto::tag::generate_tag_token();
    let body = CreateTagBody {
        tag_token: &tag_token,
        encrypted_name: &encrypted_name,
        name_nonce: &name_nonce,
        encrypted_color: color.as_ref().map(|(sealed, _)| sealed.as_str()),
        color_nonce: color.as_ref().map(|(_, nonce)| nonce.as_str()),
        parent_token: parent.map(|(token, _)| token),
    };
    let server_id = client
        .create_tag(access_token, &body)
        .await
        .map_err(|e| {
            if parent.is_some() && is_parent_rejection(&e) {
                TagOpError::ParentRejected
            } else {
                server_error("create the label", &e)
            }
        })?;
    store(
        db,
        CustomTag {
            tag_token: tag_token.clone(),
            server_id,
            name,
            keyword: None,
            position: i64::MAX,
        },
        parent.map(|(_, path)| path),
    )
}

pub fn find_label_by_name(db: &Database, name: &str) -> Result<Option<CustomTag>, TagOpError> {
    let name = clean_name(name)?;
    let tags = db.list_custom_tags().map_err(TagOpError::Server)?;
    if let Some(tag) = find_by_name(&tags, &name) {
        return Ok(Some(tag.clone()));
    }
    let wanted = crate::tags::match_key(&name);
    if wanted.is_empty() {
        return Ok(None);
    }
    let mut close = tags.iter().filter(|tag| crate::tags::match_key(&tag.name) == wanted);
    match (close.next(), close.next()) {
        (Some(tag), None) => Ok(Some(tag.clone())),
        _ => Ok(None),
    }
}

pub async fn create_label(
    db: &Database,
    client: &ApiClient,
    access_token: &str,
    identity_key: Option<&str>,
    name: &str,
) -> Result<CustomTag, TagOpError> {
    let name = clean_name(name)?;
    if let Some(tag) = find_label_by_name(db, &name)? {
        return Ok(tag);
    }
    let identity_key = identity_key.ok_or(TagOpError::Locked)?;
    create(db, client, access_token, identity_key, &name, None, None).await
}

fn renamed_path(tag: &CustomTag, name: &str) -> String {
    let path = tag.keyword.as_deref().and_then(crate::tags::keyword_text).unwrap_or_default();
    match path.rsplit_once(crate::tags::PATH_SEPARATOR) {
        Some((parent, _)) => format!("{}{}{}", parent, crate::tags::PATH_SEPARATOR, name),
        None => name.to_string(),
    }
}

pub(crate) fn name_is_taken(tags: &[CustomTag], name: &str, renaming: Option<&CustomTag>) -> bool {
    let path = renaming.map_or_else(|| name.to_string(), |tag| renamed_path(tag, name));
    let others: Vec<CustomTag> = tags
        .iter()
        .filter(|tag| renaming.is_none_or(|renaming| renaming.tag_token != tag.tag_token))
        .cloned()
        .collect();
    find_by_name(&others, &path).is_some()
}

pub async fn add_label(
    db: &Database,
    client: &ApiClient,
    access_token: &str,
    identity_key: &str,
    name: &str,
    color: Option<&str>,
) -> Result<CustomTag, TagOpError> {
    let name = clean_name(name)?;
    let _guard = db.tag_lock.lock().await;
    db.tag_writes.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    let tags = db.list_custom_tags().map_err(TagOpError::Server)?;
    if name_is_taken(&tags, &name, None) {
        return Err(TagOpError::AlreadyExists);
    }
    create(db, client, access_token, identity_key, &name, None, color).await
}

pub async fn change_label(
    db: &Database,
    client: &ApiClient,
    access_token: &str,
    identity_key: &str,
    tag_token: &str,
    new_name: Option<&str>,
    color: Option<&str>,
) -> Result<(), TagOpError> {
    let new_name = new_name.map(clean_name).transpose()?;
    let _guard = db.tag_lock.lock().await;
    db.tag_writes.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    let tags = db.list_custom_tags().map_err(TagOpError::Server)?;
    let tag = tags.iter().find(|tag| tag.tag_token == tag_token).ok_or(TagOpError::NotFound)?;
    if new_name.as_deref().is_some_and(|name| name_is_taken(&tags, name, Some(tag))) {
        return Err(TagOpError::AlreadyExists);
    }
    let sealed_name = sealed(new_name.as_deref(), identity_key)?;
    let sealed_color = sealed(color, identity_key)?;
    let body = UpdateTagBody {
        encrypted_name: sealed_name.as_ref().map(|(sealed, _)| sealed.as_str()),
        name_nonce: sealed_name.as_ref().map(|(_, nonce)| nonce.as_str()),
        encrypted_color: sealed_color.as_ref().map(|(sealed, _)| sealed.as_str()),
        color_nonce: sealed_color.as_ref().map(|(_, nonce)| nonce.as_str()),
    };
    client
        .update_tag(access_token, &tag.server_id, &body)
        .await
        .map_err(|e| server_error("update the label", &e))?;
    let Some(name) = new_name else {
        return Ok(());
    };
    let path = renamed_path(tag, &name);
    store(db, CustomTag { name, ..tag.clone() }, Some(&path))?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn resolve(
    db: &Database,
    client: &ApiClient,
    access_token: &str,
    identity_key: Option<&str>,
    tags: &mut Vec<CustomTag>,
    slots: &[Option<String>],
    keyword: &str,
    budget: &mut usize,
) -> Result<Option<String>, TagOpError> {
    if crate::tags::builtin_slot(keyword).is_some() {
        return Ok(crate::tags::slot_tag(tags.as_slice(), slots, keyword).map(|tag| tag.tag_token.clone()));
    }
    if let Some(tag) = crate::tags::find_by_keyword(tags.as_slice(), keyword) {
        return Ok(Some(tag.tag_token.clone()));
    }
    let Some(name) = crate::tags::name_for_keyword(keyword) else {
        return Ok(None);
    };
    if let Some(tag) = find_by_name(tags.as_slice(), &name) {
        return Ok(Some(tag.tag_token.clone()));
    }
    let identity_key = identity_key.ok_or(TagOpError::Locked)?;
    if *budget == 0 {
        return Err(TagOpError::TooManyNew);
    }
    *budget -= 1;
    let nested = nested_target(tags.as_slice(), &name);
    let tag = match nested {
        Some((parent_token, leaf, path)) => {
            match create(db, client, access_token, identity_key, &leaf, Some((&parent_token, &path)), None).await {
                Err(TagOpError::ParentRejected) => {
                    create(db, client, access_token, identity_key, &name, None, None).await?
                }
                other => other?,
            }
        }
        None => create(db, client, access_token, identity_key, &name, None, None).await?,
    };
    let token = tag.tag_token.clone();
    tags.push(tag);
    Ok(Some(token))
}

fn find_label<'a>(tags: &'a [CustomTag], slots: &[Option<String>], keyword: &str) -> Option<&'a CustomTag> {
    if crate::tags::builtin_slot(keyword).is_some() {
        crate::tags::slot_tag(tags, slots, keyword)
    } else {
        crate::tags::find_by_keyword(tags, keyword)
    }
}

fn push_unique(list: &mut Vec<String>, values: &[String]) {
    for value in values {
        if !list.contains(value) {
            list.push(value.clone());
        }
    }
}

fn holders(
    current: &std::collections::HashMap<String, Vec<String>>,
    item_ids: &[String],
    token: &String,
    present: bool,
) -> Vec<String> {
    item_ids
        .iter()
        .filter(|id| current.get(*id).is_some_and(|tokens| tokens.contains(token)) == present)
        .cloned()
        .collect()
}

fn fail_all<'a>(
    outcome: &mut KeywordOutcome,
    keywords: impl Iterator<Item = &'a String>,
    message: String,
) {
    for keyword in keywords {
        outcome.fail(keyword, TagOpError::Server(message.clone()));
    }
    if outcome.error.is_none() {
        outcome.error = Some(TagOpError::Server(message));
    }
}

#[allow(clippy::too_many_arguments)]
pub async fn apply_keywords(
    db: &Database,
    client: &ApiClient,
    access_token: &str,
    identity_key: Option<&str>,
    item_ids: &[String],
    op: i8,
    keywords: &[String],
    budget: &mut usize,
) -> KeywordOutcome {
    let mut outcome = KeywordOutcome::default();
    if item_ids.is_empty() || (op != 0 && keywords.is_empty()) {
        return outcome;
    }
    let _guard = db.tag_lock.lock().await;
    db.tag_writes.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    let (mut tags, slots) = match db.list_custom_tags().and_then(|tags| Ok((tags, db.builtin_tag_slots()?))) {
        Ok(loaded) => loaded,
        Err(e) => {
            let label_keywords = keywords
                .iter()
                .filter(|keyword| crate::tags::is_label_keyword(keyword));
            fail_all(&mut outcome, label_keywords, e);
            return outcome;
        }
    };
    let mut wanted: Vec<(String, String)> = Vec::new();
    for keyword in keywords {
        if !crate::tags::is_label_keyword(keyword) {
            continue;
        }
        let token = if op == -1 {
            find_label(&tags, &slots, keyword).map(|tag| tag.tag_token.clone())
        } else {
            match resolve(db, client, access_token, identity_key, &mut tags, &slots, keyword, budget).await {
                Ok(Some(token)) => Some(token),
                Ok(None) => {
                    push_unique(&mut outcome.unmapped, std::slice::from_ref(keyword));
                    None
                }
                Err(e) => {
                    outcome.fail(keyword, e);
                    None
                }
            }
        };
        if let Some(token) = token {
            if !wanted.iter().any(|(known, _)| *known == token) {
                wanted.push((token, keyword.clone()));
            }
        }
    }
    let current = match db.message_tags(item_ids) {
        Ok(current) => current,
        Err(e) => {
            fail_all(&mut outcome, wanted.iter().map(|(_, keyword)| keyword), e);
            return outcome;
        }
    };
    if op != -1 {
        for (token, keyword) in &wanted {
            let ids = holders(&current, item_ids, token, false);
            if ids.is_empty() {
                continue;
            }
            if let Err(e) = client.add_tag(access_token, &ids, token).await {
                outcome.fail(keyword, server_error("add the label", &e));
                continue;
            }
            if let Err(e) = db.add_message_tag(&ids, token) {
                outcome.fail(keyword, TagOpError::Server(e));
                continue;
            }
            push_unique(&mut outcome.changed, &ids);
        }
    }
    let mut removals: Vec<(String, String)> = Vec::new();
    if op == -1 {
        removals = wanted.clone();
    } else if op == 0 {
        for tag in &tags {
            let Some(keyword) = tag.keyword.as_ref() else {
                continue;
            };
            let held = current.values().any(|tokens| tokens.contains(&tag.tag_token));
            if held && !wanted.iter().any(|(token, _)| *token == tag.tag_token) {
                removals.push((tag.tag_token.clone(), keyword.clone()));
            }
        }
    }
    for (token, keyword) in &removals {
        let ids = holders(&current, item_ids, token, true);
        if ids.is_empty() {
            continue;
        }
        if let Err(e) = client.remove_tag(access_token, &ids, token).await {
            outcome.fail(keyword, server_error("remove the label", &e));
            continue;
        }
        if let Err(e) = db.remove_message_tag(&ids, token) {
            outcome.fail(keyword, TagOpError::Server(e));
            continue;
        }
        push_unique(&mut outcome.changed, &ids);
    }
    outcome
}

pub async fn migrate_local_keywords(
    db: &Database,
    client: &ApiClient,
    access_token: &str,
    identity_key: Option<&str>,
) -> Vec<String> {
    let Ok(tags) = db.list_custom_tags() else {
        return Vec::new();
    };
    let Ok(slots) = db.builtin_tag_slots() else {
        return Vec::new();
    };
    let done = format!("{}:{}", MIGRATION_DONE, slot_fingerprint(&slots));
    let state = db.get_sync_state(MIGRATION_STATE_KEY).ok().flatten();
    if state.as_deref() == Some(done.as_str()) {
        return Vec::new();
    }
    let attempts: u32 = state.and_then(|value| value.parse().ok()).unwrap_or(0);
    let Ok(stored) = db.local_keyword_messages() else {
        return Vec::new();
    };
    let groups: Vec<(String, Vec<String>)> = stored
        .into_iter()
        .filter(|(keyword, _)| {
            if crate::tags::builtin_slot(keyword).is_some() {
                return crate::tags::slot_tag(&tags, &slots, keyword).is_some();
            }
            crate::tags::name_for_keyword(keyword).is_some()
                || crate::tags::find_by_keyword(&tags, keyword).is_some()
        })
        .collect();
    if groups.is_empty() {
        let _ = db.set_sync_state(MIGRATION_STATE_KEY, &done);
        return Vec::new();
    }
    if identity_key.is_none() {
        return Vec::new();
    }
    let mut budget = MAX_CREATED_PER_COMMAND;
    let mut changed: Vec<String> = Vec::new();
    let mut failed = false;
    let mut paused = false;
    let mut blocked = false;
    for (keyword, ids) in &groups {
        let outcome = apply_keywords(
            db,
            client,
            access_token,
            identity_key,
            ids,
            1,
            std::slice::from_ref(keyword),
            &mut budget,
        )
        .await;
        push_unique(&mut changed, &outcome.changed);
        match outcome.error {
            None => {}
            Some(TagOpError::TooManyNew) => {
                paused = true;
                break;
            }
            Some(TagOpError::LimitReached) => {
                blocked = true;
                break;
            }
            Some(_) => failed = true,
        }
    }
    let next = if blocked {
        done
    } else if paused {
        attempts.to_string()
    } else if failed && attempts + 1 < MAX_MIGRATION_ATTEMPTS {
        (attempts + 1).to_string()
    } else {
        done
    };
    let _ = db.set_sync_state(MIGRATION_STATE_KEY, &next);
    changed
}

fn slot_fingerprint(slots: &[Option<String>]) -> String {
    slots
        .iter()
        .map(|token| token.as_deref().unwrap_or("-"))
        .collect::<Vec<_>>()
        .join(",")
}

pub async fn copy_tags(
    db: &Database,
    client: &ApiClient,
    access_token: &str,
    pairs: &[(String, String)],
) -> Result<(), TagOpError> {
    if pairs.is_empty() {
        return Ok(());
    }
    let _guard = db.tag_lock.lock().await;
    db.tag_writes.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    let sources: Vec<String> = pairs.iter().map(|(source, _)| source.clone()).collect();
    let current = db.message_tags(&sources).map_err(TagOpError::Server)?;
    let mut by_token: Vec<(String, Vec<String>)> = Vec::new();
    for (source, copy) in pairs {
        let Some(tokens) = current.get(source) else {
            continue;
        };
        for token in tokens {
            match by_token.iter_mut().find(|(known, _)| known == token) {
                Some((_, ids)) => push_unique(ids, std::slice::from_ref(copy)),
                None => by_token.push((token.clone(), vec![copy.clone()])),
            }
        }
    }
    let mut result: Result<(), TagOpError> = Ok(());
    for (token, ids) in &by_token {
        let applied = match client.add_tag(access_token, ids, token).await {
            Ok(()) => db.add_message_tag(ids, token).map_err(TagOpError::Server),
            Err(e) => Err(server_error("add the label", &e)),
        };
        if result.is_ok() {
            result = applied;
        }
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::response::IntoResponse;
    use axum::routing::post;
    use axum::{Json, Router};
    use std::sync::Arc;

    type Calls = Arc<tokio::sync::Mutex<Vec<(String, serde_json::Value)>>>;

    #[derive(Clone, Copy, PartialEq)]
    enum CreateMode {
        Accept,
        Fail,
        Limit,
        RejectParent,
        FailNested,
    }

    async fn spawn_backend(mode: CreateMode) -> (String, Calls) {
        let calls: Calls = Arc::new(tokio::sync::Mutex::new(Vec::new()));
        let c_create = calls.clone();
        let c_add = calls.clone();
        let c_remove = calls.clone();
        let app = Router::new()
            .route(
                "/mail/v1/tags",
                post(move |Json(body): Json<serde_json::Value>| {
                    let calls = c_create.clone();
                    async move {
                        let created = {
                            let mut guard = calls.lock().await;
                            guard.push(("create".to_string(), body));
                            guard.iter().filter(|(kind, _)| kind == "create").count()
                        };
                        let nested = calls
                            .lock()
                            .await
                            .last()
                            .is_some_and(|(_, body)| body.get("parent_token").is_some());
                        match mode {
                            CreateMode::RejectParent if nested => (
                                axum::http::StatusCode::BAD_REQUEST,
                                Json(serde_json::json!({
                                    "error": "tags cannot be nested this deeply",
                                    "code": "TAG_PARENT_TOO_DEEP"
                                })),
                            )
                                .into_response(),
                            CreateMode::FailNested if nested => {
                                (axum::http::StatusCode::INTERNAL_SERVER_ERROR, "boom").into_response()
                            }
                            CreateMode::Accept | CreateMode::RejectParent | CreateMode::FailNested => {
                                Json(serde_json::json!({"id": format!("srv-tag-{}", created)})).into_response()
                            }
                            CreateMode::Fail => {
                                (axum::http::StatusCode::INTERNAL_SERVER_ERROR, "boom").into_response()
                            }
                            CreateMode::Limit => (
                                axum::http::StatusCode::FORBIDDEN,
                                Json(serde_json::json!({
                                    "error": "limit reached",
                                    "code": "PLAN_LIMIT_EXCEEDED"
                                })),
                            )
                                .into_response(),
                        }
                    }
                }),
            )
            .route(
                "/bridge/v1/messages/bulk/tags",
                post(move |Json(body): Json<serde_json::Value>| {
                    let calls = c_add.clone();
                    async move {
                        calls.lock().await.push(("add".to_string(), body));
                        Json(serde_json::json!({"success": true})).into_response()
                    }
                }),
            )
            .route(
                "/bridge/v1/messages/bulk/tags/remove",
                post(move |Json(body): Json<serde_json::Value>| {
                    let calls = c_remove.clone();
                    async move {
                        calls.lock().await.push(("remove".to_string(), body));
                        Json(serde_json::json!({"success": true})).into_response()
                    }
                }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        (format!("http://127.0.0.1:{}", port), calls)
    }

    async fn setup(mode: CreateMode) -> (tempfile::TempDir, Database, ApiClient, Calls) {
        let (base, calls) = spawn_backend(mode).await;
        let dir = tempfile::tempdir().unwrap();
        let db = Database::open_with_key(dir.path(), &[7u8; 32]).unwrap();
        let client = ApiClient::new_with_base_url(&base);
        (dir, db, client, calls)
    }

    fn stored_tag(token: &str, name: &str) -> CustomTag {
        CustomTag {
            tag_token: token.to_string(),
            server_id: format!("id-{}", token),
            name: name.to_string(),
            keyword: crate::tags::keyword_for_name(name),
            position: 0,
        }
    }

    fn strings(values: &[&str]) -> Vec<String> {
        values.iter().map(|value| value.to_string()).collect()
    }

    async fn count(calls: &Calls, kind: &str) -> usize {
        calls.lock().await.iter().filter(|(k, _)| k == kind).count()
    }

    fn done_for(db: &Database) -> String {
        format!("{}:{}", MIGRATION_DONE, slot_fingerprint(&db.builtin_tag_slots().unwrap()))
    }

    #[tokio::test]
    async fn a_failed_creation_does_not_block_an_existing_label() {
        let (_dir, db, client, calls) = setup(CreateMode::Fail).await;
        db.replace_custom_tags(&[stored_tag("tok-work", "Work")]).unwrap();
        let ids = strings(&["m-1"]);
        let mut budget = MAX_CREATED_PER_COMMAND;
        let outcome = apply_keywords(
            &db,
            &client,
            "stub",
            Some("test-ik"),
            &ids,
            1,
            &strings(&["Fresh", "Work"]),
            &mut budget,
        )
        .await;

        assert_eq!(outcome.failed, strings(&["Fresh"]));
        assert!(matches!(outcome.error, Some(TagOpError::Server(_))), "{:?}", outcome.error);
        assert!(outcome.unmapped.is_empty());
        assert_eq!(outcome.changed, ids);
        assert_eq!(db.message_tags(&ids).unwrap().get("m-1").unwrap(), &strings(&["tok-work"]));
        assert_eq!(db.list_custom_tags().unwrap().len(), 1);
        assert_eq!(db.message_keywords("m-1").unwrap(), strings(&["Work"]));
        let log = calls.lock().await.clone();
        assert!(
            log.iter().any(|(kind, body)| kind == "add" && body["tag_token"] == "tok-work"),
            "{:?}",
            log
        );
        assert!(outcome.error.unwrap().imap_response().starts_with("[UNAVAILABLE]"));
    }

    #[tokio::test]
    async fn the_server_label_limit_is_reported_as_a_limit() {
        let (_dir, db, client, _calls) = setup(CreateMode::Limit).await;
        let ids = strings(&["m-1"]);
        let mut budget = MAX_CREATED_PER_COMMAND;
        let outcome = apply_keywords(
            &db,
            &client,
            "stub",
            Some("test-ik"),
            &ids,
            1,
            &strings(&["Fresh"]),
            &mut budget,
        )
        .await;

        assert_eq!(outcome.failed, strings(&["Fresh"]));
        assert_eq!(outcome.error, Some(TagOpError::LimitReached));
        assert!(TagOpError::LimitReached.imap_response().starts_with("[LIMIT]"));
        assert!(db.list_custom_tags().unwrap().is_empty());
        assert!(db.message_tags(&ids).unwrap().is_empty());
    }

    #[tokio::test]
    async fn one_command_creates_at_most_ten_labels() {
        let (_dir, db, client, calls) = setup(CreateMode::Accept).await;
        let ids = strings(&["m-1"]);
        let keywords: Vec<String> = (0..12).map(|n| format!("New{}", n)).collect();
        let mut budget = MAX_CREATED_PER_COMMAND;
        let outcome =
            apply_keywords(&db, &client, "stub", Some("test-ik"), &ids, 1, &keywords, &mut budget).await;

        assert_eq!(budget, 0);
        assert_eq!(outcome.failed, strings(&["New10", "New11"]));
        assert_eq!(outcome.error, Some(TagOpError::TooManyNew));
        assert!(TagOpError::TooManyNew.imap_response().starts_with("[LIMIT]"));
        assert_eq!(db.list_custom_tags().unwrap().len(), 10);
        assert_eq!(db.message_tags(&ids).unwrap().get("m-1").unwrap().len(), 10);
        assert_eq!(count(&calls, "create").await, 10);
        assert_eq!(count(&calls, "add").await, 10);
        let stored = db.message_keywords("m-1").unwrap();
        assert!(stored.contains(&"New9".to_string()), "{:?}", stored);
        assert!(!stored.contains(&"New10".to_string()), "{:?}", stored);
    }

    #[tokio::test]
    async fn client_internal_keywords_never_reach_the_server() {
        let (_dir, db, client, calls) = setup(CreateMode::Accept).await;
        let ids = strings(&["m-1"]);
        for op in [1, 0, -1] {
            let mut budget = MAX_CREATED_PER_COMMAND;
            let outcome = apply_keywords(
                &db,
                &client,
                "stub",
                Some("test-ik"),
                &ids,
                op,
                &strings(&["$label1", "NonJunk", "Forwarded", "seen", "MDNSent", "receipt-handled"]),
                &mut budget,
            )
            .await;
            assert!(outcome.failed.is_empty(), "{:?}", outcome);
            let unmapped = if op == -1 { Vec::new() } else { strings(&["$label1"]) };
            assert_eq!(outcome.unmapped, unmapped, "{:?}", outcome);
            assert!(outcome.changed.is_empty(), "{:?}", outcome);
            assert_eq!(outcome.error, None);
            assert_eq!(budget, MAX_CREATED_PER_COMMAND);
        }
        assert!(calls.lock().await.is_empty());
        assert!(db.list_custom_tags().unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_label_under_another_letter_case_is_reused() {
        let (_dir, db, client, calls) = setup(CreateMode::Accept).await;
        db.replace_custom_tags(&[stored_tag("tok-cheese", "K\u{e4}se")]).unwrap();
        let ids = strings(&["m-1"]);
        let keyword = crate::tags::keyword_for_name("K\u{c4}SE").unwrap();
        let mut budget = MAX_CREATED_PER_COMMAND;
        let outcome =
            apply_keywords(&db, &client, "stub", Some("test-ik"), &ids, 1, &[keyword], &mut budget).await;

        assert!(outcome.failed.is_empty(), "{:?}", outcome);
        assert!(outcome.unmapped.is_empty(), "{:?}", outcome);
        assert_eq!(outcome.error, None);
        assert_eq!(budget, MAX_CREATED_PER_COMMAND);
        assert_eq!(count(&calls, "create").await, 0);
        assert_eq!(db.message_tags(&ids).unwrap().get("m-1").unwrap(), &strings(&["tok-cheese"]));
        assert_eq!(db.list_custom_tags().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn keywords_that_cannot_name_a_label_are_reported_unmapped() {
        let (_dir, db, client, calls) = setup(CreateMode::Accept).await;
        let ids = strings(&["m-1"]);
        let mut budget = MAX_CREATED_PER_COMMAND;
        let outcome = apply_keywords(
            &db,
            &client,
            "stub",
            Some("test-ik"),
            &ids,
            1,
            &strings(&["broken&shift"]),
            &mut budget,
        )
        .await;

        assert_eq!(outcome.unmapped, strings(&["broken&shift"]));
        assert!(outcome.failed.is_empty());
        assert_eq!(outcome.error, None);
        assert!(calls.lock().await.is_empty());
    }

    #[tokio::test]
    async fn a_new_label_needs_an_unlocked_session() {
        let (_dir, db, client, calls) = setup(CreateMode::Accept).await;
        let ids = strings(&["m-1"]);
        let mut budget = MAX_CREATED_PER_COMMAND;
        let outcome =
            apply_keywords(&db, &client, "stub", None, &ids, 1, &strings(&["Fresh"]), &mut budget).await;

        assert_eq!(outcome.failed, strings(&["Fresh"]));
        assert_eq!(outcome.error, Some(TagOpError::Locked));
        assert!(calls.lock().await.is_empty());
    }

    #[tokio::test]
    async fn replacing_keywords_removes_the_labels_left_out() {
        let (_dir, db, client, calls) = setup(CreateMode::Accept).await;
        db.replace_custom_tags(&[stored_tag("tok-home", "Home"), stored_tag("tok-work", "Work")])
            .unwrap();
        let ids = strings(&["m-1"]);
        db.add_message_tag(&ids, "tok-home").unwrap();
        let mut budget = MAX_CREATED_PER_COMMAND;
        let outcome = apply_keywords(
            &db,
            &client,
            "stub",
            Some("test-ik"),
            &ids,
            0,
            &strings(&["work", "$label1"]),
            &mut budget,
        )
        .await;

        assert_eq!(outcome.error, None);
        assert_eq!(outcome.changed, ids);
        assert_eq!(db.message_tags(&ids).unwrap().get("m-1").unwrap(), &strings(&["tok-work"]));
        let log = calls.lock().await.clone();
        assert!(log.iter().any(|(kind, body)| kind == "remove" && body["tag_token"] == "tok-home"));
        assert!(log.iter().any(|(kind, body)| kind == "add" && body["tag_token"] == "tok-work"));
        assert_eq!(count(&calls, "create").await, 0);
    }

    #[tokio::test]
    async fn created_labels_are_stored_once() {
        let (_dir, db, client, _calls) = setup(CreateMode::Accept).await;
        db.replace_custom_tags(&[stored_tag("tok-home", "Home")]).unwrap();
        let ids = strings(&["m-1", "m-2"]);
        db.add_message_tag(&ids[..1], "tok-home").unwrap();
        let mut budget = MAX_CREATED_PER_COMMAND;
        let outcome = apply_keywords(
            &db,
            &client,
            "stub",
            Some("test-ik"),
            &ids,
            1,
            &strings(&["Fresh", "fresh"]),
            &mut budget,
        )
        .await;

        assert_eq!(outcome.error, None);
        assert_eq!(budget, MAX_CREATED_PER_COMMAND - 1);
        let tags = db.list_custom_tags().unwrap();
        assert_eq!(tags.len(), 2);
        assert_eq!(tags.iter().filter(|tag| tag.keyword.as_deref() == Some("Fresh")).count(), 1);
        assert_eq!(db.messages_with_tag("tok-home").unwrap(), strings(&["m-1"]));
        assert_eq!(db.message_keywords("m-2").unwrap(), strings(&["Fresh"]));
    }

    #[tokio::test]
    async fn a_new_path_keyword_becomes_a_child_of_its_parent_label() {
        let (_dir, db, client, calls) = setup(CreateMode::Accept).await;
        db.replace_custom_tags(&[stored_tag("tok-clients", "Clients")]).unwrap();
        let ids = strings(&["m-1"]);
        let mut budget = MAX_CREATED_PER_COMMAND;
        let outcome = apply_keywords(
            &db,
            &client,
            "stub",
            Some("test-ik"),
            &ids,
            1,
            &strings(&["clients/Fresh", "Missing/Leaf"]),
            &mut budget,
        )
        .await;

        assert_eq!(outcome.error, None);
        let log = calls.lock().await.clone();
        let created: Vec<&serde_json::Value> = log
            .iter()
            .filter(|(kind, _)| kind == "create")
            .map(|(_, body)| body)
            .collect();
        assert_eq!(created.len(), 2);
        assert_eq!(created[0]["parent_token"], "tok-clients");
        assert!(created[1].get("parent_token").is_none());
        let tags = db.list_custom_tags().unwrap();
        let child = tags
            .iter()
            .find(|tag| tag.keyword.as_deref() == Some("Clients/Fresh"))
            .expect("child label stored under its path");
        assert_eq!(child.name, "Fresh");
        let flat = tags
            .iter()
            .find(|tag| tag.name == "Missing/Leaf")
            .expect("flat label stored");
        let mut expected = vec![child.tag_token.clone(), flat.tag_token.clone()];
        expected.sort();
        let mut applied = db.message_tags(&ids).unwrap().get("m-1").cloned().unwrap();
        applied.sort();
        assert_eq!(applied, expected);
    }

    #[tokio::test]
    async fn a_rejected_parent_falls_back_to_a_flat_label() {
        let (_dir, db, client, calls) = setup(CreateMode::RejectParent).await;
        db.replace_custom_tags(&[stored_tag("tok-clients", "Clients")]).unwrap();
        let ids = strings(&["m-1"]);
        let mut budget = MAX_CREATED_PER_COMMAND;
        let outcome = apply_keywords(
            &db,
            &client,
            "stub",
            Some("test-ik"),
            &ids,
            1,
            &strings(&["Clients/Fresh"]),
            &mut budget,
        )
        .await;

        assert_eq!(outcome.error, None);
        assert_eq!(count(&calls, "create").await, 2);
        let tags = db.list_custom_tags().unwrap();
        assert_eq!(tags.len(), 2);
        assert!(tags.iter().any(|tag| tag.name == "Clients/Fresh"));
    }

    #[tokio::test]
    async fn a_failed_nested_creation_is_not_retried_as_a_flat_label() {
        let (_dir, db, client, calls) = setup(CreateMode::FailNested).await;
        db.replace_custom_tags(&[stored_tag("tok-clients", "Clients")]).unwrap();
        let ids = strings(&["m-1"]);
        let mut budget = MAX_CREATED_PER_COMMAND;
        let outcome = apply_keywords(
            &db,
            &client,
            "stub",
            Some("test-ik"),
            &ids,
            1,
            &strings(&["Clients/Fresh"]),
            &mut budget,
        )
        .await;

        assert_eq!(outcome.failed, strings(&["Clients/Fresh"]));
        assert!(outcome.error.unwrap().imap_response().starts_with("[UNAVAILABLE]"));
        assert_eq!(count(&calls, "create").await, 1);
        assert_eq!(db.list_custom_tags().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn the_label_limit_on_a_nested_creation_is_reported_once() {
        let (_dir, db, client, calls) = setup(CreateMode::Limit).await;
        db.replace_custom_tags(&[stored_tag("tok-clients", "Clients")]).unwrap();
        let ids = strings(&["m-1"]);
        let mut budget = MAX_CREATED_PER_COMMAND;
        let outcome = apply_keywords(
            &db,
            &client,
            "stub",
            Some("test-ik"),
            &ids,
            1,
            &strings(&["Clients/Fresh"]),
            &mut budget,
        )
        .await;

        assert_eq!(outcome.error, Some(TagOpError::LimitReached));
        assert_eq!(count(&calls, "create").await, 1);
    }

    fn cache(db: &Database, ids: &[&str]) {
        for id in ids {
            db.upsert_cached_message(id, "inbox", Some("s"), None, None, None, 1, None, None)
                .unwrap();
        }
    }

    #[tokio::test]
    async fn a_leaf_name_does_not_resolve_to_a_nested_label() {
        let (_dir, db, client, calls) = setup(CreateMode::Accept).await;
        let mut nested = stored_tag("tok-nested", "Acme");
        nested.keyword = Some("Clients/Acme".to_string());
        db.replace_custom_tags(&[stored_tag("tok-clients", "Clients"), nested]).unwrap();
        let ids = strings(&["m-1"]);
        let mut budget = MAX_CREATED_PER_COMMAND;
        let outcome = apply_keywords(
            &db,
            &client,
            "stub",
            Some("test-ik"),
            &ids,
            1,
            &strings(&["clients/acme", "Acme"]),
            &mut budget,
        )
        .await;

        assert_eq!(outcome.error, None);
        assert_eq!(count(&calls, "create").await, 1);
        let held = db.message_tags(&ids).unwrap().get("m-1").unwrap().clone();
        assert_eq!(held.len(), 2);
        assert!(held.contains(&"tok-nested".to_string()));
        assert!(!held.contains(&"tok-clients".to_string()));
        let tags = db.list_custom_tags().unwrap();
        assert_eq!(tags.len(), 3);
        assert_eq!(tags.iter().filter(|tag| tag.keyword.as_deref() == Some("Acme")).count(), 1);
    }

    #[tokio::test]
    async fn a_label_write_is_counted_for_a_running_sync_pass() {
        let (_dir, db, client, _calls) = setup(CreateMode::Accept).await;
        db.replace_custom_tags(&[stored_tag("tok-work", "Work")]).unwrap();
        let before = db.tag_writes.load(std::sync::atomic::Ordering::SeqCst);
        let mut budget = MAX_CREATED_PER_COMMAND;
        apply_keywords(
            &db,
            &client,
            "stub",
            Some("test-ik"),
            &strings(&["m-1"]),
            1,
            &strings(&["Work"]),
            &mut budget,
        )
        .await;
        copy_tags(&db, &client, "stub", &[("m-1".to_string(), "m-2".to_string())])
            .await
            .unwrap();

        assert_eq!(db.tag_writes.load(std::sync::atomic::Ordering::SeqCst), before + 2);
    }

    #[tokio::test]
    async fn stored_keywords_become_labels_once() {
        let (_dir, db, client, calls) = setup(CreateMode::Accept).await;
        cache(&db, &["m-1", "m-2"]);
        db.set_message_keywords("m-1", &strings(&["work", "$label1", "Fresh"])).unwrap();
        db.set_message_keywords("m-2", &strings(&["Work", "NonJunk"])).unwrap();
        db.set_message_keywords("gone", &strings(&["Lost"])).unwrap();
        db.replace_custom_tags(&[stored_tag("tok-work", "Work")]).unwrap();

        let mut changed = migrate_local_keywords(&db, &client, "stub", Some("test-ik")).await;
        changed.sort();

        assert_eq!(changed, strings(&["m-1", "m-2"]));
        assert_eq!(count(&calls, "create").await, 1);
        assert_eq!(db.messages_with_tag("tok-work").unwrap(), strings(&["m-1", "m-2"]));
        assert_eq!(db.message_keywords("m-1").unwrap(), strings(&["$label1", "Fresh", "Work"]));
        assert_eq!(db.message_keywords("m-2").unwrap(), strings(&["NonJunk", "Work"]));
        assert_eq!(db.list_custom_tags().unwrap().len(), 2);
        assert_eq!(db.get_sync_state(MIGRATION_STATE_KEY).unwrap().as_deref(), Some(done_for(&db).as_str()));

        let before = calls.lock().await.len();
        assert!(migrate_local_keywords(&db, &client, "stub", Some("test-ik")).await.is_empty());
        assert_eq!(calls.lock().await.len(), before);
    }

    #[tokio::test]
    async fn client_generated_keywords_reuse_the_existing_labels() {
        let (_dir, db, client, calls) = setup(CreateMode::Accept).await;
        db.replace_custom_tags(&[
            stored_tag("tok-fun", "\u{1F37F} Entretenimento"),
            stored_tag("tok-later", "Mais tarde"),
        ])
        .unwrap();
        cache(&db, &["m-1"]);
        let ids = strings(&["m-1"]);
        let mut budget = MAX_CREATED_PER_COMMAND;

        let added = apply_keywords(
            &db,
            &client,
            "stub",
            Some("test-ik"),
            &ids,
            1,
            &strings(&["&2dzffw-_entretenimento", "mais=20tarde", "&2dzffw-_unknown"]),
            &mut budget,
        )
        .await;
        assert!(added.failed.is_empty(), "{:?}", added.error);
        assert_eq!(added.unmapped, strings(&["&2dzffw-_unknown"]));
        assert_eq!(added.changed, ids);
        assert_eq!(count(&calls, "create").await, 0);
        assert_eq!(db.list_custom_tags().unwrap().len(), 2);
        assert_eq!(
            db.message_tags(&ids).unwrap().get("m-1").unwrap(),
            &strings(&["tok-fun", "tok-later"])
        );

        let removed = apply_keywords(
            &db,
            &client,
            "stub",
            Some("test-ik"),
            &ids,
            -1,
            &strings(&["MAIS_TARDE"]),
            &mut budget,
        )
        .await;
        assert_eq!(removed.changed, ids);
        assert_eq!(db.message_tags(&ids).unwrap().get("m-1").unwrap(), &strings(&["tok-fun"]));

        let replaced = apply_keywords(
            &db,
            &client,
            "stub",
            Some("test-ik"),
            &ids,
            0,
            &strings(&["mais_tarde", "$label1"]),
            &mut budget,
        )
        .await;
        assert!(replaced.failed.is_empty(), "{:?}", replaced.error);
        assert_eq!(db.message_tags(&ids).unwrap().get("m-1").unwrap(), &strings(&["tok-later"]));
        assert_eq!(count(&calls, "create").await, 0);
        assert_eq!(db.list_custom_tags().unwrap().len(), 2);
    }

    #[tokio::test]
    async fn stored_client_keywords_move_onto_their_labels() {
        let (_dir, db, client, calls) = setup(CreateMode::Accept).await;
        cache(&db, &["m-1"]);
        db.set_message_keywords(
            "m-1",
            &strings(&["&2dzffw-_entretenimento", "mais=20tarde", "$label1", "&2dzffw-_unknown"]),
        )
        .unwrap();
        db.replace_custom_tags(&[
            stored_tag("tok-fun", "\u{1F37F} Entretenimento"),
            stored_tag("tok-later", "Mais tarde"),
        ])
        .unwrap();

        let changed = migrate_local_keywords(&db, &client, "stub", Some("test-ik")).await;

        assert_eq!(changed, strings(&["m-1"]));
        assert_eq!(count(&calls, "create").await, 0);
        assert_eq!(db.list_custom_tags().unwrap().len(), 2);
        assert_eq!(
            db.message_tags(&strings(&["m-1"])).unwrap().get("m-1").unwrap(),
            &strings(&["tok-fun", "tok-later"])
        );
        let mut expected = strings(&["$label1", "&2dzffw-_unknown", "Mais&ACA-tarde"]);
        expected.push(crate::tags::keyword_for_name("\u{1F37F} Entretenimento").unwrap());
        expected.sort();
        let mut stored = db.message_keywords("m-1").unwrap();
        stored.sort();
        assert_eq!(stored, expected);
    }

    #[tokio::test]
    async fn the_keyword_migration_waits_for_an_unlocked_session() {
        let (_dir, db, client, calls) = setup(CreateMode::Accept).await;
        cache(&db, &["m-1"]);
        db.set_message_keywords("m-1", &strings(&["Fresh"])).unwrap();

        assert!(migrate_local_keywords(&db, &client, "stub", None).await.is_empty());
        assert!(calls.lock().await.is_empty());
        assert_eq!(db.get_sync_state(MIGRATION_STATE_KEY).unwrap(), None);
        assert_eq!(db.message_keywords("m-1").unwrap(), strings(&["Fresh"]));
    }

    #[tokio::test]
    async fn the_keyword_migration_stops_at_the_label_limit() {
        let (_dir, db, client, calls) = setup(CreateMode::Limit).await;
        cache(&db, &["m-1"]);
        db.set_message_keywords("m-1", &strings(&["Fresh", "Other"])).unwrap();

        assert!(migrate_local_keywords(&db, &client, "stub", Some("test-ik")).await.is_empty());
        assert_eq!(count(&calls, "create").await, 1);
        assert_eq!(db.get_sync_state(MIGRATION_STATE_KEY).unwrap().as_deref(), Some(done_for(&db).as_str()));
        assert_eq!(db.message_keywords("m-1").unwrap(), strings(&["Fresh", "Other"]));
    }

    #[tokio::test]
    async fn the_keyword_migration_gives_up_after_repeated_failures() {
        let (_dir, db, client, calls) = setup(CreateMode::Fail).await;
        cache(&db, &["m-1"]);
        db.set_message_keywords("m-1", &strings(&["Fresh"])).unwrap();

        for _ in 0..MAX_MIGRATION_ATTEMPTS + 2 {
            assert!(migrate_local_keywords(&db, &client, "stub", Some("test-ik")).await.is_empty());
        }
        assert_eq!(count(&calls, "create").await, MAX_MIGRATION_ATTEMPTS as usize);
        assert_eq!(db.get_sync_state(MIGRATION_STATE_KEY).unwrap().as_deref(), Some(done_for(&db).as_str()));
        assert_eq!(db.message_keywords("m-1").unwrap(), strings(&["Fresh"]));
    }

    #[tokio::test]
    async fn the_keyword_migration_resumes_after_the_creation_cap() {
        let (_dir, db, client, calls) = setup(CreateMode::Accept).await;
        cache(&db, &["m-1"]);
        let keywords: Vec<String> = (0..12).map(|n| format!("New{:02}", n)).collect();
        db.set_message_keywords("m-1", &keywords).unwrap();

        migrate_local_keywords(&db, &client, "stub", Some("test-ik")).await;
        assert_eq!(count(&calls, "create").await, 10);
        assert_eq!(db.get_sync_state(MIGRATION_STATE_KEY).unwrap().as_deref(), Some("0"));

        migrate_local_keywords(&db, &client, "stub", Some("test-ik")).await;
        assert_eq!(count(&calls, "create").await, 12);
        assert_eq!(db.message_tags(&strings(&["m-1"])).unwrap().get("m-1").unwrap().len(), 12);

        migrate_local_keywords(&db, &client, "stub", Some("test-ik")).await;
        assert_eq!(db.get_sync_state(MIGRATION_STATE_KEY).unwrap().as_deref(), Some(done_for(&db).as_str()));
        assert_eq!(count(&calls, "create").await, 12);
    }

    #[tokio::test]
    async fn a_copy_takes_the_labels_of_its_source() {
        let (_dir, db, client, calls) = setup(CreateMode::Accept).await;
        db.replace_custom_tags(&[stored_tag("tok-work", "Work")]).unwrap();
        db.add_message_tag(&strings(&["src-1"]), "tok-work").unwrap();
        let pairs = vec![
            ("src-1".to_string(), "copy-1".to_string()),
            ("src-2".to_string(), "copy-2".to_string()),
        ];
        copy_tags(&db, &client, "stub", &pairs).await.unwrap();

        assert_eq!(db.message_keywords("copy-1").unwrap(), strings(&["Work"]));
        assert!(db.message_keywords("copy-2").unwrap().is_empty());
        let log = calls.lock().await.clone();
        assert_eq!(log.len(), 1, "{:?}", log);
        assert_eq!(log[0].0, "add");
        assert_eq!(log[0].1["ids"], serde_json::json!(["copy-1"]));
        assert_eq!(log[0].1["tag_token"], "tok-work");
    }

    fn builtin_slot_tags() -> Vec<CustomTag> {
        vec![
            stored_tag("tok-attention", "Aten\u{E7}\u{E3}o"),
            stored_tag("tok-later", "\u{23F0} Mais tarde"),
            stored_tag("tok-spend", "Despesas"),
        ]
    }

    #[tokio::test]
    async fn builtin_tag_keywords_store_on_their_labels() {
        let (_dir, db, client, calls) = setup(CreateMode::Accept).await;
        db.replace_custom_tags(&builtin_slot_tags()).unwrap();
        cache(&db, &["m-1"]);
        let ids = strings(&["m-1"]);
        let mut budget = MAX_CREATED_PER_COMMAND;

        let added = apply_keywords(
            &db,
            &client,
            "stub",
            Some("test-ik"),
            &ids,
            1,
            &strings(&["$label5", "$label1"]),
            &mut budget,
        )
        .await;
        assert!(added.failed.is_empty(), "{:?}", added);
        assert_eq!(added.unmapped, strings(&["$label1"]));
        assert_eq!(added.changed, ids);
        assert_eq!(count(&calls, "create").await, 0);
        assert_eq!(budget, MAX_CREATED_PER_COMMAND);
        assert_eq!(db.message_tags(&ids).unwrap().get("m-1").unwrap(), &strings(&["tok-later"]));
        let log = calls.lock().await.clone();
        assert!(
            log.iter().any(|(kind, body)| kind == "add" && body["tag_token"] == "tok-later"),
            "{:?}",
            log
        );

        db.set_builtin_tag_slot(1, Some(&crate::tags::SlotOverride::Label("tok-attention".to_string())))
            .unwrap();
        let chosen = apply_keywords(
            &db,
            &client,
            "stub",
            Some("test-ik"),
            &ids,
            1,
            &strings(&["$LABEL1"]),
            &mut budget,
        )
        .await;
        assert!(chosen.unmapped.is_empty(), "{:?}", chosen);
        let mut held = db.message_tags(&ids).unwrap().get("m-1").unwrap().clone();
        held.sort();
        assert_eq!(held, strings(&["tok-attention", "tok-later"]));

        let removed = apply_keywords(
            &db,
            &client,
            "stub",
            Some("test-ik"),
            &ids,
            -1,
            &strings(&["$label5"]),
            &mut budget,
        )
        .await;
        assert_eq!(removed.changed, ids);
        assert_eq!(db.message_tags(&ids).unwrap().get("m-1").unwrap(), &strings(&["tok-attention"]));
        assert_eq!(count(&calls, "remove").await, 1);
        assert_eq!(db.list_custom_tags().unwrap().len(), 3);
    }

    #[tokio::test]
    async fn stored_builtin_tags_move_onto_labels_when_a_slot_is_mapped() {
        let (_dir, db, client, calls) = setup(CreateMode::Accept).await;
        cache(&db, &["m-1", "m-2"]);
        db.set_message_keywords("m-1", &strings(&["$label5", "$label1"])).unwrap();
        db.set_message_keywords("m-2", &strings(&["$label1", "$label4"])).unwrap();
        db.replace_custom_tags(&builtin_slot_tags()).unwrap();

        let changed = migrate_local_keywords(&db, &client, "stub", Some("test-ik")).await;
        assert_eq!(changed, strings(&["m-1"]));
        assert_eq!(count(&calls, "create").await, 0);
        assert_eq!(db.message_tags(&strings(&["m-1"])).unwrap().get("m-1").unwrap(), &strings(&["tok-later"]));
        let mut expected = vec!["$label1".to_string(), crate::tags::keyword_for_name("\u{23F0} Mais tarde").unwrap()];
        expected.sort();
        assert_eq!(db.message_keywords("m-1").unwrap(), expected);
        assert_eq!(db.get_sync_state(MIGRATION_STATE_KEY).unwrap().as_deref(), Some(done_for(&db).as_str()));
        assert!(migrate_local_keywords(&db, &client, "stub", Some("test-ik")).await.is_empty());

        db.set_builtin_tag_slot(1, Some(&crate::tags::SlotOverride::Label("tok-attention".to_string())))
            .unwrap();
        let mut changed = migrate_local_keywords(&db, &client, "stub", Some("test-ik")).await;
        changed.sort();
        assert_eq!(changed, strings(&["m-1", "m-2"]));
        assert_eq!(count(&calls, "create").await, 0);
        assert_eq!(db.messages_with_tag("tok-attention").unwrap(), strings(&["m-1", "m-2"]));
        let mut expected = vec!["$label4".to_string(), crate::tags::keyword_for_name("Aten\u{E7}\u{E3}o").unwrap()];
        expected.sort();
        assert_eq!(db.message_keywords("m-2").unwrap(), expected);
        assert_eq!(db.list_custom_tags().unwrap().len(), 3);
    }

    #[tokio::test]
    async fn renamed_builtin_tags_reach_their_labels_once_the_order_is_known() {
        let (_dir, db, client, calls) = setup(CreateMode::Accept).await;
        cache(&db, &["m-1", "m-2"]);
        db.set_message_keywords("m-1", &strings(&["$label4"])).unwrap();
        db.set_message_keywords("m-2", &strings(&["$label1", "$label2"])).unwrap();
        let names = [
            ("tok-attention", "\u{1F6A8} Aten\u{E7}\u{E3}o"),
            ("tok-work", "\u{1F4BC} Trabalho"),
            ("tok-personal", "\u{1F9D1} Pessoal"),
            ("tok-todo", "\u{1F477} Por fazer"),
            ("tok-later", "\u{1F6CC} Mais tarde"),
            ("tok-spend", "\u{1F911} Despesas"),
        ];
        let unordered: Vec<CustomTag> = names.iter().map(|(token, name)| stored_tag(token, name)).collect();
        db.replace_custom_tags(&unordered).unwrap();
        assert_eq!(db.builtin_tag_slots().unwrap()[3], None);

        let ordered: Vec<CustomTag> = names
            .iter()
            .enumerate()
            .map(|(index, (token, name))| CustomTag {
                position: index as i64,
                ..stored_tag(token, name)
            })
            .collect();
        assert!(db.replace_custom_tags(&ordered).unwrap());
        assert_eq!(
            db.builtin_tag_slots().unwrap(),
            ["tok-attention", "tok-work", "tok-personal", "tok-todo", "tok-later"]
                .iter()
                .map(|token| Some(token.to_string()))
                .collect::<Vec<_>>()
        );

        let mut changed = migrate_local_keywords(&db, &client, "stub", Some("test-ik")).await;
        changed.sort();
        assert_eq!(changed, strings(&["m-1", "m-2"]));
        assert_eq!(count(&calls, "create").await, 0);
        assert_eq!(db.messages_with_tag("tok-todo").unwrap(), strings(&["m-1"]));
        assert_eq!(db.messages_with_tag("tok-attention").unwrap(), strings(&["m-2"]));
        assert_eq!(db.messages_with_tag("tok-work").unwrap(), strings(&["m-2"]));

        let ids = strings(&["m-2"]);
        let mut budget = MAX_CREATED_PER_COMMAND;
        let added = apply_keywords(&db, &client, "stub", Some("test-ik"), &ids, 1, &strings(&["$label4"]), &mut budget).await;
        assert!(added.unmapped.is_empty(), "{:?}", added);
        assert_eq!(db.messages_with_tag("tok-todo").unwrap(), strings(&["m-1", "m-2"]));
        assert!(!db.replace_custom_tags(&ordered).unwrap());
    }

    #[tokio::test]
    async fn a_label_made_for_a_builtin_tag_is_created_once() {
        let (_dir, db, client, calls) = setup(CreateMode::Accept).await;
        db.replace_custom_tags(&builtin_slot_tags()).unwrap();
        cache(&db, &["m-1"]);
        db.set_message_keywords("m-1", &strings(&["$label4"])).unwrap();

        assert!(matches!(
            create_label(&db, &client, "stub", None, "Por fazer").await,
            Err(TagOpError::Locked)
        ));
        assert!(matches!(
            create_label(&db, &client, "stub", Some("test-ik"), "   ").await,
            Err(TagOpError::Invalid(_))
        ));
        let made = create_label(&db, &client, "stub", Some("test-ik"), " Por fazer ").await.unwrap();
        assert_eq!(made.name, "Por fazer");
        assert_eq!(count(&calls, "create").await, 1);
        let again = create_label(&db, &client, "stub", Some("test-ik"), "por fazer").await.unwrap();
        assert_eq!(again.tag_token, made.tag_token);
        let existing = create_label(&db, &client, "stub", Some("test-ik"), "despesas").await.unwrap();
        assert_eq!(existing.tag_token, "tok-spend");
        assert_eq!(count(&calls, "create").await, 1);
        assert_eq!(db.list_custom_tags().unwrap().len(), 4);

        db.set_builtin_tag_slot(4, Some(&crate::tags::SlotOverride::Label(made.tag_token.clone())))
            .unwrap();
        let changed = migrate_local_keywords(&db, &client, "stub", Some("test-ik")).await;
        assert!(changed.contains(&"m-1".to_string()), "{:?}", changed);
        assert_eq!(db.messages_with_tag(&made.tag_token).unwrap(), strings(&["m-1"]));
        assert_eq!(count(&calls, "create").await, 1);
    }

    #[tokio::test]
    async fn a_label_is_found_by_its_name_without_the_emoji() {
        let (_dir, db, client, calls) = setup(CreateMode::Accept).await;
        db.replace_custom_tags(&[
            stored_tag("tok-todo", "\u{1F477} Por fazer"),
            stored_tag("tok-later-a", "\u{23F0} Mais tarde"),
            stored_tag("tok-later-b", "Mais tarde!"),
        ])
        .unwrap();

        let found = find_label_by_name(&db, "por fazer").unwrap().unwrap();
        assert_eq!(found.tag_token, "tok-todo");
        assert_eq!(find_label_by_name(&db, "\u{1F477} Por fazer").unwrap().unwrap().tag_token, "tok-todo");
        assert!(find_label_by_name(&db, "Mais tarde").unwrap().is_none());
        assert!(find_label_by_name(&db, "\u{1F477}").unwrap().is_none());
        assert!(find_label_by_name(&db, "Despesas").unwrap().is_none());

        let reused = create_label(&db, &client, "stub", Some("test-ik"), "Por fazer").await.unwrap();
        assert_eq!(reused.tag_token, "tok-todo");
        assert_eq!(count(&calls, "create").await, 0);
    }
}
