//
// Aster Communications Inc.
//
// Copyright (c) 2026 Aster Communications Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later
//
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use serde_json::{json, Value};

use crate::error::BridgeError;
use crate::jmap::dispatcher::MethodError;
use crate::jmap::state::JmapContext;

fn strip_header_chars(s: &str) -> String {
    s.chars()
        .filter(|c| *c != '\r' && *c != '\n' && *c != '\0')
        .collect()
}

const SUBMISSION_PROPERTIES: &[&str] = &[
    "id",
    "identityId",
    "emailId",
    "threadId",
    "envelope",
    "sendAt",
    "undoStatus",
    "deliveryStatus",
    "dsnBlobIds",
    "mdnBlobIds",
];
const MAX_CHANGES: usize = 500;
const SUBMISSIONS_KEPT: usize = 1_000;
const DEFAULT_QUERY_LIMIT: i64 = 50;
const MAX_QUERY_LIMIT: i64 = 500;
const UTC_DATE_FORMAT: &str = "%Y-%m-%dT%H:%M:%SZ";

fn utc_now() -> String {
    chrono::Utc::now().format(UTC_DATE_FORMAT).to_string()
}

pub(crate) fn requested_properties(
    args: &Value,
    known: &[&str],
) -> Result<Option<Vec<String>>, MethodError> {
    let list = match args.get("properties") {
        None | Some(Value::Null) => return Ok(None),
        Some(Value::Array(list)) => list,
        Some(_) => return Err(MethodError::invalid_args("properties must be a list of names")),
    };
    let mut names: Vec<String> = Vec::new();
    for entry in list {
        let name = entry
            .as_str()
            .ok_or_else(|| MethodError::invalid_args("properties must be a list of names"))?;
        if !known.contains(&name) {
            return Err(MethodError::invalid_args(format!("unknown property: {}", name)));
        }
        names.push(name.to_string());
    }
    Ok(Some(names))
}

pub(crate) fn project(value: Value, properties: &Option<Vec<String>>) -> Value {
    let (Some(properties), Value::Object(map)) = (properties, &value) else {
        return value;
    };
    let kept: serde_json::Map<String, Value> = map
        .iter()
        .filter(|(key, _)| key.as_str() == "id" || properties.iter().any(|p| p == *key))
        .map(|(key, v)| (key.clone(), v.clone()))
        .collect();
    Value::Object(kept)
}

fn submission_json(row: &crate::db::JmapSubmissionRow) -> Value {
    json!({
        "id": row.id,
        "identityId": row.identity_id,
        "emailId": row.email_id,
        "threadId": row.thread_id,
        "envelope": serde_json::from_str::<Value>(&row.envelope).unwrap_or(Value::Null),
        "sendAt": row.send_at,
        "undoStatus": row.undo_status,
        "deliveryStatus": null,
        "dsnBlobIds": [],
        "mdnBlobIds": [],
    })
}

pub async fn get(ctx: &Arc<JmapContext>, args: Value) -> Result<Value, MethodError> {
    let account_id = ctx.require_account(&args).await?;
    let properties = requested_properties(&args, SUBMISSION_PROPERTIES)?;
    let rows = ctx
        .db
        .jmap_submission_list()
        .map_err(|e| MethodError::new("serverError", e))?;
    let mut list: Vec<Value> = Vec::new();
    let mut not_found: Vec<String> = Vec::new();
    match args.get("ids") {
        None | Some(Value::Null) => list.extend(rows.iter().map(submission_json)),
        Some(Value::Array(ids)) => {
            if ids.len() > super::MAX_OBJECTS_IN_GET {
                return Err(MethodError::new(
                    "requestTooLarge",
                    format!("ids exceeds maxObjectsInGet ({})", super::MAX_OBJECTS_IN_GET),
                ));
            }
            for id in ids {
                let id = id
                    .as_str()
                    .ok_or_else(|| MethodError::invalid_args("ids must be a list of strings"))?;
                match rows.iter().find(|row| row.id == id) {
                    Some(row) => list.push(submission_json(row)),
                    None => not_found.push(id.to_string()),
                }
            }
        }
        Some(_) => return Err(MethodError::invalid_args("ids must be a list of strings")),
    }
    let state = ctx.db.jmap_state_get("EmailSubmission").unwrap_or(0);
    Ok(json!({
        "accountId": account_id,
        "state": state.to_string(),
        "list": list.into_iter().map(|v| project(v, &properties)).collect::<Vec<_>>(),
        "notFound": not_found,
    }))
}

pub async fn changes(ctx: &Arc<JmapContext>, args: Value) -> Result<Value, MethodError> {
    let account_id = ctx.require_account(&args).await?;
    let since_state = args
        .get("sinceState")
        .and_then(|v| v.as_str())
        .ok_or_else(|| MethodError::invalid_args("sinceState required"))?;
    let max_changes = match args.get("maxChanges") {
        None | Some(Value::Null) => MAX_CHANGES,
        Some(v) => match v.as_u64() {
            Some(n) if n >= 1 => n.min(MAX_CHANGES as u64) as usize,
            _ => return Err(MethodError::invalid_args("maxChanges must be a positive integer")),
        },
    };
    let current = ctx
        .db
        .jmap_state_get("EmailSubmission")
        .map_err(|e| MethodError::new("serverError", e))?;
    let since = match since_state.parse::<i64>() {
        Ok(n) if (0..=current).contains(&n) => n,
        _ => {
            return Err(MethodError::new(
                "cannotCalculateChanges",
                "sinceState is not a state this server knows",
            ))
        }
    };
    let (entries, partial_state, too_old, has_more) = ctx
        .db
        .jmap_changes_since_limited("EmailSubmission", since, max_changes)
        .map_err(|e| MethodError::new("serverError", e))?;
    if too_old {
        return Err(MethodError::new("cannotCalculateChanges", "sinceState too old"));
    }
    let new_state = if has_more { partial_state } else { partial_state.max(current) };
    let (created, updated, destroyed) = crate::jmap::methods::mailbox::partition_ops(entries);
    Ok(json!({
        "accountId": account_id,
        "oldState": since.to_string(),
        "newState": new_state.to_string(),
        "hasMoreChanges": has_more,
        "created": created,
        "updated": updated,
        "destroyed": destroyed,
    }))
}

fn utc_date_value(filter: &Value, key: &str) -> Result<chrono::DateTime<chrono::Utc>, MethodError> {
    filter
        .get(key)
        .and_then(|v| v.as_str())
        .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok())
        .map(|d| d.with_timezone(&chrono::Utc))
        .ok_or_else(|| MethodError::invalid_args(format!("{} must be a UTCDate", key)))
}

fn id_list(filter: &Value, key: &str) -> Result<Vec<String>, MethodError> {
    filter
        .get(key)
        .and_then(|v| v.as_array())
        .and_then(|list| list.iter().map(|v| v.as_str().map(String::from)).collect())
        .ok_or_else(|| MethodError::invalid_args(format!("{} must be a list of ids", key)))
}

fn submission_matches(row: &crate::db::JmapSubmissionRow, filter: &Value) -> Result<bool, MethodError> {
    let Some(map) = filter.as_object() else {
        return Err(MethodError::invalid_args("a filter must be an object"));
    };
    if let Some(operator) = map.get("operator") {
        let conditions = map
            .get("conditions")
            .and_then(|v| v.as_array())
            .ok_or_else(|| MethodError::invalid_args("a filter operator needs conditions"))?;
        let mut hits = Vec::with_capacity(conditions.len());
        for condition in conditions {
            hits.push(submission_matches(row, condition)?);
        }
        return match operator.as_str() {
            Some("AND") => Ok(hits.iter().all(|h| *h)),
            Some("OR") => Ok(hits.iter().any(|h| *h)),
            Some("NOT") => Ok(!hits.iter().any(|h| *h)),
            _ => Err(MethodError::invalid_args("operator must be AND, OR or NOT")),
        };
    }
    for key in map.keys() {
        let known = ["identityIds", "emailIds", "threadIds", "undoStatus", "before", "after"];
        if !known.contains(&key.as_str()) {
            return Err(MethodError::new(
                "unsupportedFilter",
                format!("unknown filter property: {}", key),
            ));
        }
    }
    let sent = chrono::DateTime::parse_from_rfc3339(&row.send_at)
        .map(|d| d.with_timezone(&chrono::Utc))
        .ok();
    let mut holds = true;
    if map.contains_key("identityIds") {
        holds &= id_list(filter, "identityIds")?.contains(&row.identity_id);
    }
    if map.contains_key("emailIds") {
        holds &= id_list(filter, "emailIds")?.contains(&row.email_id);
    }
    if map.contains_key("threadIds") {
        holds &= id_list(filter, "threadIds")?.contains(&row.thread_id);
    }
    if let Some(status) = map.get("undoStatus") {
        let status = status
            .as_str()
            .ok_or_else(|| MethodError::invalid_args("undoStatus must be a string"))?;
        holds &= row.undo_status == status;
    }
    if map.contains_key("before") {
        let before = utc_date_value(filter, "before")?;
        holds &= sent.is_some_and(|at| at < before);
    }
    if map.contains_key("after") {
        let after = utc_date_value(filter, "after")?;
        holds &= sent.is_some_and(|at| at >= after);
    }
    Ok(holds)
}

fn sort_submissions(rows: &mut [crate::db::JmapSubmissionRow], sort: Option<&Value>) -> Result<(), MethodError> {
    let comparators: Vec<(String, bool)> = match sort {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Array(list)) => {
            let mut out = Vec::new();
            for entry in list {
                let property = entry
                    .get("property")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| MethodError::invalid_args("a sort needs a property"))?;
                if !["emailId", "threadId", "sentAt"].contains(&property) {
                    return Err(MethodError::new(
                        "unsupportedSort",
                        format!("cannot sort by {}", property),
                    ));
                }
                let ascending = entry.get("isAscending").and_then(|v| v.as_bool()).unwrap_or(true);
                out.push((property.to_string(), ascending));
            }
            out
        }
        Some(_) => return Err(MethodError::invalid_args("sort must be a list")),
    };
    rows.sort_by(|a, b| {
        for (property, ascending) in &comparators {
            let order = match property.as_str() {
                "emailId" => a.email_id.cmp(&b.email_id),
                "threadId" => a.thread_id.cmp(&b.thread_id),
                _ => a.send_at.cmp(&b.send_at),
            };
            let order = if *ascending { order } else { order.reverse() };
            if order != std::cmp::Ordering::Equal {
                return order;
            }
        }
        a.id.cmp(&b.id)
    });
    Ok(())
}

pub async fn query(ctx: &Arc<JmapContext>, args: Value) -> Result<Value, MethodError> {
    let account_id = ctx.require_account(&args).await?;
    let limit = match args.get("limit").and_then(|v| v.as_i64()) {
        Some(n) if n < 0 => return Err(MethodError::invalid_args("limit must not be negative")),
        Some(n) => n.min(MAX_QUERY_LIMIT),
        None => DEFAULT_QUERY_LIMIT,
    };
    let mut rows = ctx
        .db
        .jmap_submission_list()
        .map_err(|e| MethodError::new("serverError", e))?;
    if let Some(filter) = args.get("filter").filter(|f| !f.is_null()) {
        let probe = crate::db::JmapSubmissionRow {
            id: String::new(),
            email_id: String::new(),
            thread_id: String::new(),
            identity_id: String::new(),
            envelope: String::new(),
            send_at: String::new(),
            undo_status: String::new(),
        };
        submission_matches(&probe, filter)?;
        let mut kept = Vec::with_capacity(rows.len());
        for row in rows {
            if submission_matches(&row, filter)? {
                kept.push(row);
            }
        }
        rows = kept;
    }
    sort_submissions(&mut rows, args.get("sort"))?;
    let total = rows.len() as i64;
    let position = match args.get("anchor").and_then(|v| v.as_str()) {
        Some(anchor) => {
            let offset = args.get("anchorOffset").and_then(|v| v.as_i64()).unwrap_or(0);
            let index = rows
                .iter()
                .position(|row| row.id == anchor)
                .ok_or_else(|| MethodError::new("anchorNotFound", "anchor is not in the results"))?;
            (index as i64).saturating_add(offset).max(0)
        }
        None => match args.get("position").and_then(|v| v.as_i64()).unwrap_or(0) {
            p if p < 0 => total.saturating_add(p).max(0),
            p => p,
        },
    };
    let ids: Vec<String> = rows
        .into_iter()
        .skip(position as usize)
        .take(limit as usize)
        .map(|row| row.id)
        .collect();
    let state = ctx.db.jmap_state_get("EmailSubmission").unwrap_or(0);
    let mut out = json!({
        "accountId": account_id,
        "queryState": state.to_string(),
        "canCalculateChanges": false,
        "position": position,
        "ids": ids,
        "limit": limit,
    });
    if args.get("calculateTotal").and_then(|v| v.as_bool()).unwrap_or(false) {
        out["total"] = json!(total);
    }
    Ok(out)
}

pub async fn query_changes(ctx: &Arc<JmapContext>, args: Value) -> Result<Value, MethodError> {
    ctx.require_account(&args).await?;
    Err(MethodError::new(
        "cannotCalculateChanges",
        "queryChanges not supported; re-query",
    ))
}

async fn submission_body(
    ctx: &Arc<JmapContext>,
    msg: &crate::db::CachedMessage,
    resolved_id: &str,
    sender_email: String,
    sender_alias_hash: Option<String>,
    sender_display_name: Option<String>,
) -> Result<Value, String> {
    let recipients_str = msg.recipients.clone().unwrap_or_default();
    let to_list: Vec<String> = recipients_str
        .split(',')
        .map(|s| strip_header_chars(s.trim()))
        .filter(|s| !s.is_empty())
        .collect();
    let body_content = msg.body_text.clone().unwrap_or_default();
    let meta: Value = msg
        .raw_headers
        .as_deref()
        .and_then(|r| serde_json::from_str(r).ok())
        .unwrap_or(Value::Null);
    let is_html = meta.get("is_html").and_then(|v| v.as_bool()).unwrap_or(false);
    let cc_list = meta_address_list(&meta, "cc");
    let bcc_list = meta_address_list(&meta, "bcc");
    let final_body = if body_content.is_empty() {
        " ".to_string()
    } else {
        body_content
    };
    let mut body = json!({
        "to": to_list,
        "subject": strip_header_chars(&msg.subject.clone().unwrap_or_default()),
        "body": final_body,
        "is_html": is_html,
        "sender_email": sender_email,
        "is_e2e_encrypted": false,
        "client_source": "bridge",
    });
    if is_html {
        body["body_html"] = body["body"].clone();
    }
    if !cc_list.is_empty() {
        body["cc"] = json!(cc_list);
    }
    if !bcc_list.is_empty() {
        body["bcc"] = json!(bcc_list);
    }
    if let Some(hash) = sender_alias_hash {
        body["sender_alias_hash"] = json!(hash);
    }
    if let Some(dn) = sender_display_name {
        body["sender_display_name"] = json!(dn);
    }
    if msg.attachments_state == crate::db::ATTACHMENTS_ON_DEMAND {
        use crate::sync::poller::on_demand::{ensure_attachments, is_on_demand, AttachmentFill};
        let fill = ensure_attachments(&ctx.db, &ctx.client, &ctx.session, resolved_id, Some(&ctx.broadcaster)).await;
        if fill == AttachmentFill::Unavailable || is_on_demand(&ctx.db, resolved_id) {
            return Err("the attachments of this message could not be downloaded; try again later".to_string());
        }
    } else if msg.attachments_state != crate::db::ATTACHMENTS_STORED {
        return Ok(body);
    }
    let stored = ctx
        .db
        .get_message_attachments(resolved_id)
        .map_err(|_| "the attachments of this message could not be read; try again later".to_string())?;
    if stored.is_empty() {
        return Ok(body);
    }
    let outgoing: Vec<crate::crypto::attachment::OutgoingAttachment> = stored
        .into_iter()
        .map(|a| crate::crypto::attachment::OutgoingAttachment {
            name: a.name,
            mime_type: a.content_type,
            content_id: a.content_id,
            is_inline: a.is_inline,
            data: a.data,
        })
        .collect();
    let (passphrase, identity_key, access_token) = {
        let s = ctx.session.read().await;
        (
            zeroize::Zeroizing::new(s.vault_passphrase.clone()),
            s.identity_key.clone().map(zeroize::Zeroizing::new),
            s.access_token.clone(),
        )
    };
    let seal_to_identity = identity_key.is_some()
        && crate::crypto::sent_copy::format_writes_enabled(&ctx.client, &access_token).await;
    let sealed = tokio::task::spawn_blocking(move || {
        let own_key = identity_key
            .as_deref()
            .map(|k| k.as_str())
            .filter(|_| seal_to_identity);
        crate::crypto::attachment::seal_send_attachments_with_own_key(&outgoing, &passphrase, own_key)
    })
    .await;
    match sealed {
        Ok(Ok(list)) => {
            body["attachments"] = Value::Array(list);
            Ok(body)
        }
        Ok(Err(e)) => Err(format!("attachment sealing failed: {}", e)),
        Err(e) => Err(format!("attachment sealing did not finish: {}", e)),
    }
}

fn draft_reply(
    ctx: &Arc<JmapContext>,
    msg: &crate::db::CachedMessage,
) -> crate::smtp::reply_thread::ResolvedReply {
    let reply_to_id = msg
        .raw_headers
        .as_deref()
        .and_then(|r| serde_json::from_str::<Value>(r).ok())
        .and_then(|m| m.get("reply_to_id").and_then(|v| v.as_str()).map(String::from))
        .filter(|id| !id.is_empty());
    match reply_to_id {
        Some(id) => crate::smtp::reply_thread::resolve_draft_reply(&ctx.db, &id),
        None => crate::smtp::reply_thread::ResolvedReply::default(),
    }
}

async fn attach_sent_copy(ctx: &Arc<JmapContext>, body: &mut Value) {
    let (from_email, identity_key, passphrase, access_token) = {
        let s = ctx.session.read().await;
        (
            s.email.clone(),
            s.identity_key.clone().map(zeroize::Zeroizing::new),
            zeroize::Zeroizing::new(s.vault_passphrase.clone()),
            s.access_token.clone(),
        )
    };
    let seal_to_identity =
        crate::crypto::sent_copy::format_writes_enabled(&ctx.client, &access_token).await;
    crate::crypto::envelope_v2::ensure_envelope_v2_admission(&ctx.client, &access_token).await;
    let mut payload = std::mem::take(body);
    let joined = tokio::task::spawn_blocking(move || {
        crate::smtp::reply_thread::attach_sent_copy(
            &mut payload,
            &from_email,
            None,
            identity_key.as_deref().map(|k| k.as_str()),
            &passphrase,
            seal_to_identity,
        );
        payload
    })
    .await;
    match joined {
        Ok(p) => *body = p,
        Err(e) => tracing::warn!("sent copy task did not finish: {}", e),
    }
}

fn meta_address_list(meta: &Value, key: &str) -> Vec<String> {
    meta.get(key)
        .and_then(|v| v.as_str())
        .unwrap_or_default()
        .split(',')
        .map(|s| strip_header_chars(s.trim()))
        .filter(|s| !s.is_empty())
        .collect()
}

const SUBMISSION_ID_PREFIX: &str = "submission-";
const MAX_RCPT_TO: usize = 100;
const MAX_RCPT_TO_ENTRIES: usize = MAX_RCPT_TO * 4;
const MAX_ADDRESS_CHARS: usize = 254;
const MAX_LOCAL_PART_CHARS: usize = 64;
const MAX_DOMAIN_LABEL_CHARS: usize = 63;

fn email_id_of(sub: &Value, created_ids: &HashMap<String, String>) -> Result<String, Value> {
    let invalid = |description: &str| {
        json!({
            "type": "invalidProperties",
            "properties": ["emailId"],
            "description": description,
        })
    };
    let raw = sub
        .get("emailId")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| invalid("emailId is required"))?;
    match raw.strip_prefix('#') {
        Some(creation_id) => created_ids
            .get(creation_id)
            .cloned()
            .ok_or_else(|| invalid("emailId refers to a creation id that was not created in this request")),
        None => Ok(raw.to_string()),
    }
}

fn valid_envelope_address(address: &str) -> bool {
    if address.is_empty() || address.len() > MAX_ADDRESS_CHARS {
        return false;
    }
    let Some((local, domain)) = address.split_once('@') else {
        return false;
    };
    if local.is_empty() || local.len() > MAX_LOCAL_PART_CHARS || domain.contains('@') {
        return false;
    }
    let local_ok = local.chars().all(|c| {
        !c.is_control()
            && !c.is_whitespace()
            && !matches!(c, '<' | '>' | '(' | ')' | '[' | ']' | '\\' | ',' | ';' | ':' | '"' | '@')
    });
    let labels: Vec<&str> = domain.split('.').collect();
    let domain_ok = labels.len() >= 2
        && labels.iter().all(|label| {
            !label.is_empty()
                && label.len() <= MAX_DOMAIN_LABEL_CHARS
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '-' || (!c.is_ascii() && c.is_alphanumeric()))
        });
    local_ok && domain_ok
}

fn has_parameters(address: &Value) -> bool {
    match address.get("parameters") {
        None | Some(Value::Null) => false,
        Some(Value::Object(map)) => !map.is_empty(),
        Some(_) => true,
    }
}

struct Envelope {
    mail_from: String,
    rcpt_to: Vec<String>,
}

fn parse_envelope(sub: &Value) -> Result<Option<Envelope>, Value> {
    let invalid = |property: &str, description: &str| {
        json!({
            "type": "invalidProperties",
            "properties": [property],
            "description": description,
        })
    };
    let envelope = match sub.get("envelope") {
        None | Some(Value::Null) => return Ok(None),
        Some(Value::Object(map)) => map,
        Some(_) => return Err(invalid("envelope", "envelope must be an object")),
    };

    let mail_from_value = envelope
        .get("mailFrom")
        .filter(|v| v.is_object())
        .ok_or_else(|| invalid("envelope/mailFrom", "mailFrom is required"))?;
    if has_parameters(mail_from_value) {
        return Err(invalid("envelope/mailFrom", "mailFrom parameters are not supported"));
    }
    let mail_from = mail_from_value
        .get("email")
        .and_then(|v| v.as_str())
        .filter(|s| valid_envelope_address(s))
        .ok_or_else(|| invalid("envelope/mailFrom", "mailFrom needs a valid email address"))?
        .to_string();

    let entries = envelope
        .get("rcptTo")
        .and_then(|v| v.as_array())
        .ok_or_else(|| invalid("envelope/rcptTo", "rcptTo must list the recipients"))?;
    if entries.is_empty() {
        return Err(json!({
            "type": "noRecipients",
            "description": "rcptTo must list at least one recipient",
        }));
    }
    if entries.len() > MAX_RCPT_TO_ENTRIES {
        return Err(too_many_recipients());
    }
    let mut rcpt_to: Vec<String> = Vec::new();
    let mut invalid_recipients: Vec<Value> = Vec::new();
    for entry in entries {
        if !entry.is_object() {
            return Err(invalid("envelope/rcptTo", "every rcptTo entry must be an object"));
        }
        if has_parameters(entry) {
            return Err(invalid("envelope/rcptTo", "rcptTo parameters are not supported"));
        }
        let Some(address) = entry.get("email").and_then(|v| v.as_str()) else {
            return Err(invalid("envelope/rcptTo", "every rcptTo entry needs an email address"));
        };
        if !valid_envelope_address(address) {
            invalid_recipients.push(json!(address));
            continue;
        }
        if !rcpt_to.iter().any(|seen| seen.eq_ignore_ascii_case(address)) {
            if rcpt_to.len() == MAX_RCPT_TO {
                return Err(too_many_recipients());
            }
            rcpt_to.push(address.to_string());
        }
    }
    if !invalid_recipients.is_empty() {
        return Err(json!({
            "type": "invalidRecipients",
            "invalidRecipients": invalid_recipients,
            "description": "some rcptTo addresses are not valid",
        }));
    }
    Ok(Some(Envelope { mail_from, rcpt_to }))
}

fn send_error_json(error: &BridgeError) -> Value {
    let kind = match error {
        BridgeError::EncryptionSettingUnknown(_) | BridgeError::RecipientLookupUnavailable(_) => "serverFail",
        _ => "forbiddenToSend",
    };
    json!({"type": kind, "description": error.to_string()})
}

fn too_many_recipients() -> Value {
    json!({
        "type": "tooManyRecipients",
        "maxRecipients": MAX_RCPT_TO,
        "description": "rcptTo lists too many recipients",
    })
}

fn bare_address(recipient: &str) -> &str {
    match (recipient.rfind('<'), recipient.rfind('>')) {
        (Some(open), Some(close)) if open < close => recipient[open + 1..close].trim(),
        _ => recipient.trim(),
    }
}

fn string_list(body: &Value, key: &str) -> Vec<String> {
    body.get(key)
        .and_then(|v| v.as_array())
        .map(|a| a.iter().filter_map(|v| v.as_str().map(String::from)).collect())
        .unwrap_or_default()
}

fn set_list(body: &mut Value, key: &str, list: Vec<String>) {
    if list.is_empty() {
        if let Some(map) = body.as_object_mut() {
            map.remove(key);
        }
    } else {
        body[key] = json!(list);
    }
}

fn names(list: &[String], address: &str) -> bool {
    list.iter()
        .any(|entry| bare_address(entry).eq_ignore_ascii_case(address))
}

fn has_recipients(body: &Value) -> bool {
    ["to", "cc", "bcc"]
        .iter()
        .any(|key| !string_list(body, key).is_empty())
}

fn apply_envelope(body: &mut Value, rcpt_to: &[String]) -> Result<(), Value> {
    let to = string_list(body, "to");
    let cc = string_list(body, "cc");
    let in_envelope = |entry: &str| names(rcpt_to, bare_address(entry));
    if to.iter().chain(cc.iter()).any(|entry| !in_envelope(entry)) {
        return Err(json!({
            "type": "invalidProperties",
            "properties": ["envelope/rcptTo"],
            "description": "every To and Cc recipient of the message must be in rcptTo",
        }));
    }
    let mut bcc: Vec<String> = Vec::new();
    for entry in string_list(body, "bcc") {
        let address = bare_address(&entry);
        if in_envelope(&entry) && !names(&to, address) && !names(&cc, address) && !names(&bcc, address) {
            bcc.push(entry.clone());
        }
    }
    for address in rcpt_to {
        if !names(&to, address) && !names(&cc, address) && !names(&bcc, address) {
            bcc.push(address.clone());
        }
    }
    set_list(body, "bcc", bcc);
    Ok(())
}

fn create_properties_error(sub: &Value) -> Option<Value> {
    let invalid = |properties: Vec<String>, description: &str| {
        Some(json!({
            "type": "invalidProperties",
            "properties": properties,
            "description": description,
        }))
    };
    let Some(map) = sub.as_object() else {
        return invalid(Vec::new(), "an EmailSubmission must be an object");
    };
    const SERVER_SET: [&str; 6] = ["id", "threadId", "undoStatus", "deliveryStatus", "dsnBlobIds", "mdnBlobIds"];
    let unknown: Vec<String> = map
        .keys()
        .filter(|key| {
            !["identityId", "emailId", "envelope", "sendAt"].contains(&key.as_str())
                && !SERVER_SET.contains(&key.as_str())
        })
        .cloned()
        .collect();
    if !unknown.is_empty() {
        return invalid(unknown, "unknown EmailSubmission property");
    }
    match map.get("sendAt") {
        None | Some(Value::Null) => None,
        Some(value) => match value.as_str().and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok()) {
            Some(at) if at.with_timezone(&chrono::Utc) <= chrono::Utc::now() + chrono::Duration::seconds(60) => None,
            Some(_) => invalid(
                vec!["sendAt".to_string()],
                "delayed send is not supported (maxDelayedSend is 0)",
            ),
            None => invalid(vec!["sendAt".to_string()], "sendAt must be a UTCDate"),
        },
    }
}

fn forbidden_from(sender: Option<&str>, own: &[String]) -> bool {
    let address = bare_address(sender.unwrap_or_default());
    address.contains('@') && !own.iter().any(|mine| mine.eq_ignore_ascii_case(address))
}

fn envelope_json(mail_from: &str, body: &Value) -> Value {
    let mut rcpt_to: Vec<String> = Vec::new();
    for key in ["to", "cc", "bcc"] {
        for entry in string_list(body, key) {
            let address = bare_address(&entry);
            if !names(&rcpt_to, address) {
                rcpt_to.push(address.to_string());
            }
        }
    }
    json!({
        "mailFrom": {"email": mail_from, "parameters": null},
        "rcptTo": rcpt_to.iter().map(|a| json!({"email": a, "parameters": null})).collect::<Vec<_>>(),
    })
}

fn fresh_submission_id(ctx: &Arc<JmapContext>, email_id: &str) -> String {
    let first = format!("{}{}", SUBMISSION_ID_PREFIX, email_id);
    let mut candidate = first.clone();
    let mut n = 1;
    while ctx.db.jmap_submission_get(&candidate).ok().flatten().is_some() {
        n += 1;
        candidate = format!("{}-{}", first, n);
    }
    candidate
}

fn email_id_of_submission(ctx: &Arc<JmapContext>, submission_id: &str) -> Option<String> {
    match ctx.db.jmap_submission_get(submission_id) {
        Ok(Some(row)) => Some(row.email_id),
        _ => submission_id.strip_prefix(SUBMISSION_ID_PREFIX).map(String::from),
    }
}

fn on_success_arguments_error(args: &Value) -> Option<MethodError> {
    match args.get("onSuccessUpdateEmail") {
        None | Some(Value::Null) | Some(Value::Object(_)) => {}
        Some(_) => return Some(MethodError::invalid_args("onSuccessUpdateEmail must be an object")),
    }
    match args.get("onSuccessDestroyEmail") {
        None | Some(Value::Null) => None,
        Some(Value::Array(list)) if list.iter().all(|v| v.is_string()) => None,
        Some(_) => Some(MethodError::invalid_args("onSuccessDestroyEmail must be a list of ids")),
    }
}

pub async fn on_success_email_set(
    ctx: &Arc<JmapContext>,
    args: &Value,
    result: &Value,
) -> Option<Result<Value, MethodError>> {
    let update_on_success = args.get("onSuccessUpdateEmail").and_then(|v| v.as_object());
    let destroy_on_success = args.get("onSuccessDestroyEmail").and_then(|v| v.as_array());
    if update_on_success.is_none() && destroy_on_success.is_none() {
        return None;
    }
    let created = result.get("created").and_then(|v| v.as_object())?;
    let account_id = result.get("accountId").cloned().unwrap_or(Value::Null);

    let mut email_by_reference: HashMap<String, String> = HashMap::new();
    for (creation_id, entry) in created {
        let Some(submission_id) = entry.get("id").and_then(|v| v.as_str()) else {
            continue;
        };
        let Some(email_id) = email_id_of_submission(ctx, submission_id) else {
            continue;
        };
        email_by_reference.insert(format!("#{}", creation_id), email_id.clone());
        email_by_reference.insert(submission_id.to_string(), email_id);
    }

    let mut destroy: Vec<String> = Vec::new();
    for reference in destroy_on_success.into_iter().flatten() {
        let Some(email_id) = reference.as_str().and_then(|r| email_by_reference.get(r)) else {
            continue;
        };
        if !destroy.contains(email_id) {
            destroy.push(email_id.clone());
        }
    }
    let mut update = serde_json::Map::new();
    for (reference, patch) in update_on_success.into_iter().flatten() {
        let Some(email_id) = email_by_reference.get(reference) else {
            continue;
        };
        if destroy.contains(email_id) {
            continue;
        }
        if files_draft_as_sent(ctx, email_id, patch) {
            destroy.push(email_id.clone());
        } else {
            update.insert(email_id.clone(), patch.clone());
        }
    }
    if update.is_empty() && destroy.is_empty() {
        return None;
    }

    let request = json!({"accountId": account_id, "update": update, "destroy": destroy});
    Some(crate::jmap::methods::email::set(ctx, request, &mut HashMap::new()).await)
}

fn files_draft_as_sent(ctx: &Arc<JmapContext>, email_id: &str, patch: &Value) -> bool {
    let Some(patch) = patch.as_object() else {
        return false;
    };
    match ctx.db.get_cached_message(email_id) {
        Ok(Some(cached)) if cached.folder == "drafts" => {}
        _ => return false,
    }
    let labels = crate::jmap::store::mailbox_id_to_label_map(&ctx.db);
    let label_of = |id: &str| labels.get(id).map(String::as_str);
    let mut leaves_drafts = false;
    let mut enters_sent = false;
    let mut clears_draft = false;
    let mut moves = false;
    for (key, value) in patch {
        let Some(key) = crate::jmap::methods::email::normalize_patch_key(key) else {
            continue;
        };
        if key == "/keywords/$draft" && matches!(value, Value::Null | Value::Bool(false)) {
            clears_draft = true;
        }
        if key == "keywords" {
            clears_draft = value
                .as_object()
                .is_some_and(|set| set.get("$draft").and_then(|v| v.as_bool()) != Some(true));
        }
        if key == "mailboxIds" || key.starts_with("/mailboxIds/") {
            moves = true;
        }
        if key == "mailboxIds" {
            let Some(set) = value.as_object() else {
                return false;
            };
            let mut members = set.iter().filter(|(_, v)| v.as_bool() == Some(true));
            return matches!(
                (members.next(), members.next()),
                (Some((id, _)), None) if label_of(id) == Some("sent")
            );
        }
        let Some(id) = key.strip_prefix("/mailboxIds/") else {
            continue;
        };
        match (label_of(id), value) {
            (Some("drafts"), Value::Null | Value::Bool(false)) => leaves_drafts = true,
            (Some("sent"), Value::Bool(true)) => enters_sent = true,
            _ => {}
        }
    }
    (leaves_drafts && enters_sent) || (clears_draft && !moves)
}

pub async fn set(
    ctx: &Arc<JmapContext>,
    args: Value,
    created_ids_out: &mut HashMap<String, String>,
) -> Result<Value, MethodError> {
    set_if(ctx, args, created_ids_out, None, &|_| true, &AtomicBool::new(false)).await
}

fn changed_before_sending() -> Value {
    json!({"type": "forbiddenToSend", "description": "It changed before it was sent."})
}

pub(crate) async fn set_if(
    ctx: &Arc<JmapContext>,
    args: Value,
    created_ids_out: &mut HashMap<String, String>,
    send_id: Option<&str>,
    may_send: &(dyn Fn(&crate::db::CachedMessage) -> bool + Send + Sync),
    sealed: &AtomicBool,
) -> Result<Value, MethodError> {
    let account_id = ctx.require_account(&args).await?;
    if let Some(error) = on_success_arguments_error(&args) {
        return Err(error);
    }
    let creates = args
        .get("create")
        .and_then(|v| v.as_object())
        .cloned()
        .unwrap_or_default();
    let update_count = args.get("update").and_then(|v| v.as_object()).map_or(0, |v| v.len());
    let destroy_count = args.get("destroy").and_then(|v| v.as_array()).map_or(0, |v| v.len());
    if creates.len() + update_count + destroy_count > super::MAX_OBJECTS_IN_SET {
        return Err(MethodError::new(
            "requestTooLarge",
            format!("exceeds maxObjectsInSet ({})", super::MAX_OBJECTS_IN_SET),
        ));
    }

    let mut created = serde_json::Map::new();
    let mut not_created = serde_json::Map::new();

    let old_state = ctx.db.jmap_state_get("EmailSubmission").unwrap_or(0);
    if let Some(expected) = args.get("ifInState").and_then(|v| v.as_str()) {
        if expected != old_state.to_string() {
            return Err(MethodError::new("stateMismatch", "email submission state has changed"));
        }
    }
    let access_token = ctx.session.read().await.access_token.clone();

    for (creation_id, sub) in creates {
        if let Some(error) = create_properties_error(&sub) {
            not_created.insert(creation_id.clone(), error);
            continue;
        }
        let resolved_id = match email_id_of(&sub, created_ids_out) {
            Ok(id) => id,
            Err(error) => {
                not_created.insert(creation_id.clone(), error);
                continue;
            }
        };

        let msg = match ctx.db.get_cached_message(&resolved_id) {
            Ok(Some(m)) => m,
            _ => {
                not_created.insert(
                    creation_id.clone(),
                    json!({"type": "invalidProperties", "properties": ["emailId"], "description": "email not found"}),
                );
                continue;
            }
        };

        if !may_send(&msg) {
            not_created.insert(creation_id.clone(), changed_before_sending());
            continue;
        }

        let expected_primary = format!("identity-{}", account_id);
        let Some(requested_identity_id) = sub
            .get("identityId")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string())
        else {
            not_created.insert(
                creation_id.clone(),
                json!({"type": "invalidProperties", "properties": ["identityId"], "description": "identityId is required"}),
            );
            continue;
        };

        let (resolved_sender, own_addresses) = {
            let s = ctx.session.read().await;
            let resolved = match requested_identity_id.as_str() {
                id if id == expected_primary => Some((s.email.clone(), None, None)),
                id => s
                    .send_identities
                    .iter()
                    .filter(|i| {
                        i.enabled && i.kind != crate::auth::session::SendIdentityKind::Primary
                    })
                    .find(|i| {
                        crate::jmap::methods::identity::identity_id(&account_id, i) == id
                    })
                    .map(|i| {
                        (
                            i.address.clone(),
                            i.auth_hash_b64.clone(),
                            i.display_name.clone(),
                        )
                    }),
            };
            let mut own = vec![s.email.clone()];
            own.extend(s.send_identities.iter().filter(|i| i.enabled).map(|i| i.address.clone()));
            (resolved, own)
        };

        let (sender_email, sender_alias_hash, sender_display_name) = match resolved_sender {
            Some(t) => t,
            None => {
                not_created.insert(
                    creation_id.clone(),
                    json!({"type": "invalidProperties", "properties": ["identityId"], "description": "unknown identityId"}),
                );
                continue;
            }
        };

        if crate::smtp::server::sender_is_blocked(&ctx.session, &ctx.client, &sender_email).await {
            not_created.insert(
                creation_id.clone(),
                json!({"type": "forbiddenToSend", "description": "sending is disabled for this identity"}),
            );
            continue;
        }
        if forbidden_from(msg.sender.as_deref(), &own_addresses) {
            not_created.insert(
                creation_id.clone(),
                json!({"type": "forbiddenFrom", "description": "the From address of the message is not one of the user's addresses"}),
            );
            continue;
        }

        let envelope = match parse_envelope(&sub) {
            Ok(envelope) => envelope,
            Err(error) => {
                not_created.insert(creation_id.clone(), error);
                continue;
            }
        };
        if let Some(envelope) = &envelope {
            if !envelope.mail_from.eq_ignore_ascii_case(&sender_email) {
                not_created.insert(
                    creation_id.clone(),
                    json!({
                        "type": "forbiddenMailFrom",
                        "description": "the envelope's mailFrom is not the address of the identity",
                    }),
                );
                continue;
            }
        }

        let mail_from = sender_email.clone();
        let body = match submission_body(
            ctx,
            &msg,
            &resolved_id,
            sender_email,
            sender_alias_hash,
            sender_display_name,
        )
        .await
        {
            Ok(_) if !may_send(&msg) => {
                not_created.insert(creation_id, changed_before_sending());
                continue;
            }
            Ok(mut b) => {
                if let Some(envelope) = &envelope {
                    if let Err(error) = apply_envelope(&mut b, &envelope.rcpt_to) {
                        not_created.insert(creation_id, error);
                        continue;
                    }
                }
                if !has_recipients(&b) {
                    not_created.insert(
                        creation_id,
                        json!({"type": "noRecipients", "description": "the message has no recipients"}),
                    );
                    continue;
                }
                let stored_envelope = envelope_json(&mail_from, &b);
                let reply = draft_reply(ctx, &msg);
                crate::smtp::reply_thread::apply_reply_thread(&mut b, &ctx.client, &access_token, &reply).await;
                crate::smtp::branding::apply_branding_preference(
                    &mut b,
                    &ctx.session,
                    &ctx.client,
                    &access_token,
                )
                .await;
                attach_sent_copy(ctx, &mut b).await;
                if crate::crypto::mail_legacy_retirement::is_mail_legacy_retired()
                    && b.get("encrypted_envelope").is_none()
                {
                    not_created.insert(creation_id, json!({"type": "serverFail"}));
                    continue;
                }
                if let Some(send_id) = send_id {
                    b["client_send_id"] = json!(send_id);
                }
                let unsealed = b.clone();
                if let Err(e) = crate::crypto::internal_send::seal_internal_body(
                    &mut b,
                    &ctx.session,
                    &ctx.client,
                    &ctx.db,
                    &access_token,
                )
                .await
                {
                    not_created.insert(creation_id, send_error_json(&e));
                    continue;
                }
                (b, unsealed, stored_envelope)
            }
            Err(description) => {
                not_created.insert(
                    creation_id,
                    json!({"type": "forbiddenToSend", "description": description}),
                );
                continue;
            }
        };

        let (body, unsealed, stored_envelope) = body;
        sealed.store(crate::smtp::server::is_sealed(&body), Ordering::Relaxed);
        if !may_send(&msg) {
            not_created.insert(creation_id, changed_before_sending());
            continue;
        }
        let mut outcome = ctx.client.send_mail(&access_token, &body).await;
        if let Err(error) = &outcome {
            if crate::crypto::internal_send::learn_self_copy_required(&ctx.session, error).await {
                let mut again = unsealed;
                outcome = match crate::crypto::internal_send::seal_internal_body(
                    &mut again,
                    &ctx.session,
                    &ctx.client,
                    &ctx.db,
                    &access_token,
                )
                .await
                {
                    Ok(()) if !may_send(&msg) => {
                        not_created.insert(creation_id, changed_before_sending());
                        continue;
                    }
                    Ok(()) => {
                        sealed.store(crate::smtp::server::is_sealed(&again), Ordering::Relaxed);
                        ctx.client.send_mail(&access_token, &again).await
                    }
                    Err(sealing_error) => Err(sealing_error),
                };
            }
        }
        match outcome {
            Ok(_) => {
                let sub_id = fresh_submission_id(ctx, &resolved_id);
                let row = crate::db::JmapSubmissionRow {
                    id: sub_id.clone(),
                    email_id: resolved_id.clone(),
                    thread_id: msg.thread_id.clone().unwrap_or_else(|| resolved_id.clone()),
                    identity_id: requested_identity_id.clone(),
                    envelope: stored_envelope.to_string(),
                    send_at: utc_now(),
                    undo_status: "final".to_string(),
                };
                match ctx.db.jmap_submission_put(&row) {
                    Ok(()) => {
                        record_change(ctx, &sub_id, "created");
                        prune_submissions(ctx, SUBMISSIONS_KEPT);
                    }
                    Err(e) => tracing::warn!("could not keep the submission record: {}", e),
                }
                created.insert(creation_id.clone(), submission_json(&row));
                created_ids_out.insert(creation_id, sub_id);
            }
            Err(e) => {
                let mut problem = send_error_json(&e);
                if send_id.is_some() && crate::smtp::server::is_transient_send_error(&e) {
                    problem["mayHaveBeenSent"] = json!(true);
                }
                not_created.insert(creation_id, problem);
            }
        }
    }

    let mut not_updated = serde_json::Map::new();
    if let Some(updates) = args.get("update").and_then(|v| v.as_object()) {
        for (id, patch) in updates {
            not_updated.insert(id.clone(), update_error(ctx, id, patch));
        }
    }
    let mut destroyed: Vec<String> = Vec::new();
    let mut not_destroyed = serde_json::Map::new();
    for id in args.get("destroy").and_then(|v| v.as_array()).into_iter().flatten() {
        let Some(id) = id.as_str() else { continue };
        match ctx.db.jmap_submission_delete(id) {
            Ok(true) => {
                record_change(ctx, id, "destroyed");
                destroyed.push(id.to_string());
            }
            _ => {
                not_destroyed.insert(id.to_string(), json!({"type": "notFound"}));
            }
        }
    }

    let new_state = ctx.db.jmap_state_get("EmailSubmission").unwrap_or(0);
    Ok(json!({
        "accountId": account_id,
        "oldState": old_state.to_string(),
        "newState": new_state.to_string(),
        "created": created,
        "notCreated": not_created,
        "updated": null,
        "notUpdated": if not_updated.is_empty() { Value::Null } else { Value::Object(not_updated) },
        "destroyed": destroyed,
        "notDestroyed": if not_destroyed.is_empty() { Value::Null } else { Value::Object(not_destroyed) },
    }))
}

fn record_change(ctx: &Arc<JmapContext>, id: &str, op: &str) {
    if let Ok(state) = ctx.db.jmap_state_bump("EmailSubmission") {
        let _ = ctx.db.jmap_change_log_append("EmailSubmission", state, id, op);
    }
}

fn prune_submissions(ctx: &Arc<JmapContext>, keep: usize) {
    match ctx.db.jmap_submission_prune(keep) {
        Ok(ids) => {
            for id in ids {
                record_change(ctx, &id, "destroyed");
            }
        }
        Err(e) => tracing::warn!("could not prune the submission records: {}", e),
    }
}

fn update_error(ctx: &Arc<JmapContext>, id: &str, patch: &Value) -> Value {
    if !matches!(ctx.db.jmap_submission_get(id), Ok(Some(_))) {
        return json!({"type": "notFound"});
    }
    let Some(map) = patch.as_object() else {
        return json!({"type": "invalidPatch", "description": "the patch must be an object"});
    };
    let others: Vec<&String> = map.keys().filter(|key| key.as_str() != "undoStatus").collect();
    if !others.is_empty() {
        return json!({
            "type": "invalidProperties",
            "properties": others,
            "description": "only undoStatus can be updated",
        });
    }
    if map.get("undoStatus").and_then(|v| v.as_str()) != Some("canceled") {
        return json!({
            "type": "invalidProperties",
            "properties": ["undoStatus"],
            "description": "undoStatus can only be set to canceled",
        });
    }
    json!({
        "type": "cannotUnsendSubmission",
        "description": "the message has already been handed over for delivery",
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::session::Session;
    use crate::db::Database;
    use serde_json::Value;
    use tokio::sync::{broadcast, RwLock};
    use uuid::Uuid;

    fn ok(r: Result<Value, MethodError>) -> Value {
        match r {
            Ok(v) => v,
            Err(e) => panic!("expected ok, got error: {} {}", e.kind, e.message),
        }
    }

    fn err_kind(r: Result<Value, MethodError>) -> String {
        match r {
            Ok(_) => panic!("expected error, got ok"),
            Err(e) => e.kind,
        }
    }

    fn test_ctx() -> (Arc<JmapContext>, String, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let db = Arc::new(Database::open_with_key(dir.path(), &[3u8; 32]).unwrap());
        db.seed_jmap_mailboxes().unwrap();
        let account = Uuid::new_v4();
        let session = Arc::new(RwLock::new(Session {
            data_kek: None,
            user_id: account,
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
        }));
        let client = Arc::new(crate::api_client::ApiClient::new());
        let (tx, _rx) = broadcast::channel(8);
        (JmapContext::new(session, db, client, tx), account.to_string(), dir)
    }

    fn add_msg(ctx: &Arc<JmapContext>, id: &str) {
        ctx.db
            .upsert_cached_message(id, "drafts", Some("Subj"), Some("tester@aster.test"), Some("to@x.com, two@y.com"), Some("2026-01-01T00:00:00Z"), 10, Some("body"), Some("{}"))
            .unwrap();
    }

    fn open_sealed(value: &Value) -> (Vec<u8>, Value) {
        use aes_gcm::aead::Aead;
        use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
        use base64::engine::general_purpose::STANDARD;
        use base64::Engine as _;
        let meta_bytes = STANDARD
            .decode(value["recipient_encrypted_meta"].as_str().unwrap())
            .unwrap();
        let meta: Value = serde_json::from_slice(&meta_bytes).unwrap();
        let key = STANDARD.decode(meta["session_key"].as_str().unwrap()).unwrap();
        let nonce = STANDARD.decode(value["data_nonce"].as_str().unwrap()).unwrap();
        let ct = STANDARD.decode(value["encrypted_data"].as_str().unwrap()).unwrap();
        let cipher = Aes256Gcm::new_from_slice(&key).unwrap();
        let aad = crate::crypto::attachment::attachment_data_aad(0);
        let payload = aes_gcm::aead::Payload { msg: ct.as_ref(), aad: &aad };
        (cipher.decrypt(Nonce::from_slice(&nonce), payload).unwrap(), meta)
    }

    #[tokio::test]
    async fn submission_body_carries_html_cc_bcc_and_attachments() {
        let (ctx, _a, _d) = test_ctx();
        let meta = json!({
            "is_html": true,
            "cc": "cc1@x.com, cc2@y.com",
            "bcc": "hidden@z.com",
            "attachment_count": 1
        })
        .to_string();
        ctx.db
            .upsert_cached_message(
                "d1",
                "drafts",
                Some("Files"),
                Some("tester@aster.test"),
                Some("to@x.com"),
                Some("2026-01-01T00:00:00Z"),
                10,
                Some("<p>hello</p>"),
                Some(&meta),
            )
            .unwrap();
        ctx.db
            .replace_message_attachments(
                "d1",
                &[crate::db::CachedAttachment {
                    seq: 0,
                    name: "notes.txt".to_string(),
                    content_type: "text/plain".to_string(),
                    content_id: None,
                    is_inline: false,
                    size: 5,
                    data: b"notes".to_vec(),
                }],
            )
            .unwrap();
        ctx.db
            .set_attachments_state("d1", crate::db::ATTACHMENTS_STORED)
            .unwrap();
        let msg = ctx.db.get_cached_message("d1").unwrap().unwrap();
        let body = submission_body(&ctx, &msg, "d1", "tester@aster.test".to_string(), None, None)
            .await
            .unwrap();
        assert_eq!(body["to"], json!(["to@x.com"]));
        assert_eq!(body["cc"], json!(["cc1@x.com", "cc2@y.com"]));
        assert_eq!(body["bcc"], json!(["hidden@z.com"]));
        assert_eq!(body["is_html"], json!(true));
        assert_eq!(body["body_html"], json!("<p>hello</p>"));
        let list = body["attachments"].as_array().unwrap();
        assert_eq!(list.len(), 1);
        let (plain, meta) = open_sealed(&list[0]);
        assert_eq!(plain, b"notes");
        assert_eq!(meta["filename"], "notes.txt");
        assert_eq!(meta["content_type"], "text/plain");
    }

    #[tokio::test]
    async fn a_message_that_changes_while_it_is_prepared_is_not_sent() {
        let (ctx, account, _dir) = ctx_with_disabled_sender(false).await;
        add_msg(&ctx, "e1");
        for unchanged_checks in [1, 2] {
            let asked = std::sync::atomic::AtomicUsize::new(0);
            let may_send =
                |_: &crate::db::CachedMessage| asked.fetch_add(1, Ordering::SeqCst) < unchanged_checks;
            let args = json!({"create": {"c1": {"emailId": "e1", "identityId": format!("identity-{account}")}}});
            let sealed = AtomicBool::new(false);
            let res = ok(set_if(&ctx, args, &mut HashMap::new(), None, &may_send, &sealed).await);
            assert_eq!(res["notCreated"]["c1"]["type"], "forbiddenToSend", "{res}");
            assert_eq!(res["notCreated"]["c1"]["description"], "It changed before it was sent.");
        }
    }

    #[tokio::test]
    async fn a_message_whose_attachments_cannot_be_read_is_not_sent() {
        let (ctx, _account, _dir) = test_ctx();
        add_msg(&ctx, "p1");
        ctx.db.set_attachments_state("p1", crate::db::ATTACHMENTS_STORED).unwrap();
        let msg = ctx.db.get_cached_message("p1").unwrap().unwrap();
        ctx.db
            .with_conn(|conn| conn.execute_batch("ALTER TABLE message_attachment RENAME TO elsewhere"))
            .unwrap();
        let body = submission_body(&ctx, &msg, "p1", "tester@aster.test".to_string(), None, None).await;
        assert!(body.is_err(), "{body:?}");
    }

    #[tokio::test]
    async fn submission_body_plain_message_has_no_extras() {
        let (ctx, _a, _d) = test_ctx();
        add_msg(&ctx, "p1");
        let msg = ctx.db.get_cached_message("p1").unwrap().unwrap();
        let body = submission_body(&ctx, &msg, "p1", "tester@aster.test".to_string(), None, None)
            .await
            .unwrap();
        assert_eq!(body["is_html"], json!(false));
        assert!(body.get("body_html").is_none());
        assert!(body.get("cc").is_none());
        assert!(body.get("bcc").is_none());
        assert!(body.get("attachments").is_none());
        assert_eq!(body["to"], json!(["to@x.com", "two@y.com"]));
    }

    #[tokio::test]
    async fn submission_body_skips_attachments_that_are_not_stored() {
        let (ctx, _a, _d) = test_ctx();
        add_msg(&ctx, "p2");
        ctx.db
            .set_attachments_state("p2", crate::db::ATTACHMENTS_PENDING)
            .unwrap();
        let msg = ctx.db.get_cached_message("p2").unwrap().unwrap();
        let body = submission_body(&ctx, &msg, "p2", "tester@aster.test".to_string(), None, None)
            .await
            .unwrap();
        assert!(body.get("attachments").is_none());
    }

    #[test]
    fn draft_reply_reads_reply_to_id_from_draft_meta() {
        let (ctx, _a, _d) = test_ctx();
        ctx.db
            .upsert_cached_message("parent", "inbox", Some("S"), None, None, None, 1, None, Some(r#"{"message_id":"<root@x.test>"}"#))
            .unwrap();
        ctx.db
            .upsert_cached_message("d1", "drafts", Some("Re: S"), None, Some("to@x.com"), None, 1, Some("hi"), Some(r#"{"reply_to_id":"parent"}"#))
            .unwrap();
        let msg = ctx.db.get_cached_message("d1").unwrap().unwrap();
        let reply = draft_reply(&ctx, &msg);
        assert_eq!(reply.parent_aster_id.as_deref(), Some("parent"));
        assert_eq!(reply.in_reply_to.as_deref(), Some("<root@x.test>"));
        add_msg(&ctx, "d2");
        let plain = ctx.db.get_cached_message("d2").unwrap().unwrap();
        assert_eq!(draft_reply(&ctx, &plain), crate::smtp::reply_thread::ResolvedReply::default());
    }

    #[tokio::test]
    async fn attach_sent_copy_uses_session_keys() {
        let (ctx, _a, _d) = test_ctx();
        {
            let mut s = ctx.session.write().await;
            s.identity_key = Some("ik".to_string());
            s.vault_passphrase = b"vault-pass".to_vec();
        }
        let mut body = json!({"to": ["to@x.com"], "subject": "S", "body": "hi", "is_html": false, "sender_email": "tester@aster.test"});
        attach_sent_copy(&ctx, &mut body).await;
        assert_eq!(body["folder_token"], json!(crate::smtp::reply_thread::sent_folder_token("ik")));
        assert!(body["encrypted_envelope"].as_str().is_some());
        assert_eq!(body["to"], json!(["to@x.com"]));
    }

    #[tokio::test]
    async fn a_reply_sent_over_jmap_keeps_its_reply_headers_in_the_sent_copy() {
        let (ctx, _a, _d) = test_ctx();
        {
            let mut s = ctx.session.write().await;
            s.identity_key = Some("ik".to_string());
            s.vault_passphrase = b"vault-pass".to_vec();
        }
        ctx.db
            .upsert_cached_message(
                "parent",
                "inbox",
                Some("S"),
                Some("them@x.test"),
                None,
                None,
                1,
                None,
                Some(r#"{"message_id":"<parent@x.test>","references":"<root@x.test>"}"#),
            )
            .unwrap();
        ctx.db
            .upsert_cached_message("d1", "drafts", Some("Re: S"), None, Some("them@x.test"), None, 1, Some("hi"), Some(r#"{"reply_to_id":"parent"}"#))
            .unwrap();
        let msg = ctx.db.get_cached_message("d1").unwrap().unwrap();
        let mut body = submission_body(&ctx, &msg, "d1", "tester@aster.test".to_string(), None, None)
            .await
            .unwrap();
        let reply = draft_reply(&ctx, &msg);
        body["in_reply_to"] = json!(reply.in_reply_to.clone().unwrap());
        attach_sent_copy(&ctx, &mut body).await;
        let opened = crate::crypto::envelope::decrypt_envelope(
            body["encrypted_envelope"].as_str().unwrap(),
            body["envelope_nonce"].as_str(),
            b"vault-pass",
            Some("ik"),
            &[],
        )
        .unwrap();
        let env: Value = serde_json::from_str(&opened).unwrap();
        assert_eq!(env["in_reply_to"], "<root@x.test> <parent@x.test>");
        assert_eq!(env["references"], "<root@x.test> <parent@x.test>");
    }

    #[test]
    fn strip_header_chars_removes_crlf_nul() {
        assert_eq!(strip_header_chars("a\r\nb\0c"), "abc");
        assert_eq!(strip_header_chars("clean"), "clean");
    }

    #[tokio::test]
    async fn get_reports_unknown_ids_as_not_found() {
        let (ctx, _a, _d) = test_ctx();
        let res = ok(get(&ctx, json!({"ids": ["s1", "s2"]})).await);
        assert!(res["list"].as_array().unwrap().is_empty());
        assert_eq!(res["notFound"], json!(["s1", "s2"]));
    }

    fn put_submission(ctx: &Arc<JmapContext>, id: &str, email: &str, send_at: &str) {
        let row = crate::db::JmapSubmissionRow {
            id: id.to_string(),
            email_id: email.to_string(),
            thread_id: format!("t-{}", email),
            identity_id: "identity-x".to_string(),
            envelope: json!({"mailFrom": {"email": "tester@aster.test", "parameters": null}, "rcptTo": []}).to_string(),
            send_at: send_at.to_string(),
            undo_status: "final".to_string(),
        };
        ctx.db.jmap_submission_put(&row).unwrap();
        record_change(ctx, id, "created");
    }

    #[tokio::test]
    async fn get_returns_a_kept_submission_with_every_property() {
        let (ctx, _a, _d) = test_ctx();
        put_submission(&ctx, "submission-e1", "e1", "2026-01-01T00:00:00Z");
        let res = ok(get(&ctx, json!({"ids": ["submission-e1", "nope"]})).await);
        let sub = &res["list"][0];
        assert_eq!(sub["emailId"], json!("e1"));
        assert_eq!(sub["threadId"], json!("t-e1"));
        assert_eq!(sub["identityId"], json!("identity-x"));
        assert_eq!(sub["undoStatus"], json!("final"));
        assert_eq!(sub["sendAt"], json!("2026-01-01T00:00:00Z"));
        assert_eq!(sub["envelope"]["mailFrom"]["email"], json!("tester@aster.test"));
        assert_eq!(sub["deliveryStatus"], Value::Null);
        assert_eq!(sub["dsnBlobIds"], json!([]));
        assert_eq!(sub["mdnBlobIds"], json!([]));
        assert_eq!(res["notFound"], json!(["nope"]));
        assert_eq!(res["state"], json!("1"));
    }

    #[tokio::test]
    async fn get_honours_properties_and_refuses_unknown_ones() {
        let (ctx, _a, _d) = test_ctx();
        put_submission(&ctx, "submission-e1", "e1", "2026-01-01T00:00:00Z");
        let res = ok(get(&ctx, json!({"properties": ["undoStatus"]})).await);
        assert_eq!(res["list"][0], json!({"id": "submission-e1", "undoStatus": "final"}));
        assert_eq!(
            err_kind(get(&ctx, json!({"properties": ["colour"]})).await),
            "invalidArguments"
        );
    }

    #[tokio::test]
    async fn changes_lists_created_and_destroyed_submissions() {
        let (ctx, _a, _d) = test_ctx();
        put_submission(&ctx, "submission-e1", "e1", "2026-01-01T00:00:00Z");
        put_submission(&ctx, "submission-e2", "e2", "2026-01-02T00:00:00Z");
        let res = ok(set(&ctx, json!({"destroy": ["submission-e1"]}), &mut HashMap::new()).await);
        assert_eq!(res["destroyed"], json!(["submission-e1"]));
        let res = ok(changes(&ctx, json!({"sinceState": "0"})).await);
        assert_eq!(res["created"], json!(["submission-e2"]));
        assert_eq!(res["destroyed"], json!(["submission-e1"]));
        assert_eq!(res["newState"], json!("3"));
        let res = ok(changes(&ctx, json!({"sinceState": "3"})).await);
        assert_eq!(res["created"], json!([]));
        assert_eq!(err_kind(changes(&ctx, json!({})).await), "invalidArguments");
    }

    #[tokio::test]
    async fn changes_refuses_a_state_it_never_gave_out() {
        let (ctx, _a, _d) = test_ctx();
        put_submission(&ctx, "submission-e1", "e1", "2026-01-01T00:00:00Z");
        for since in ["2", "-1", "soon"] {
            assert_eq!(
                err_kind(changes(&ctx, json!({"sinceState": since})).await),
                "cannotCalculateChanges"
            );
        }
    }

    #[tokio::test]
    async fn changes_honours_max_changes_and_continues_from_the_new_state() {
        let (ctx, _a, _d) = test_ctx();
        put_submission(&ctx, "submission-e1", "e1", "2026-01-01T00:00:00Z");
        put_submission(&ctx, "submission-e2", "e2", "2026-01-02T00:00:00Z");
        let res = ok(changes(&ctx, json!({"sinceState": "0", "maxChanges": 1})).await);
        assert_eq!(res["created"], json!(["submission-e1"]));
        assert_eq!(res["hasMoreChanges"], json!(true));
        assert_eq!(res["newState"], json!("1"));
        let res = ok(changes(&ctx, json!({"sinceState": "1", "maxChanges": 1})).await);
        assert_eq!(res["created"], json!(["submission-e2"]));
        assert_eq!(res["hasMoreChanges"], json!(false));
        assert_eq!(res["newState"], json!("2"));
        for max_changes in [json!(0), json!(-1), json!("5")] {
            assert_eq!(
                err_kind(changes(&ctx, json!({"sinceState": "0", "maxChanges": max_changes})).await),
                "invalidArguments"
            );
        }
    }

    #[tokio::test]
    async fn pruned_submissions_are_reported_as_destroyed() {
        let (ctx, _a, _d) = test_ctx();
        put_submission(&ctx, "submission-e1", "e1", "2026-01-01T00:00:00Z");
        put_submission(&ctx, "submission-e2", "e2", "2026-01-02T00:00:00Z");
        prune_submissions(&ctx, 1);
        let res = ok(changes(&ctx, json!({"sinceState": "2"})).await);
        assert_eq!(res["destroyed"], json!(["submission-e1"]));
        assert_eq!(res["newState"], json!("3"));
        assert!(ctx.db.jmap_submission_get("submission-e2").unwrap().is_some());
    }

    #[tokio::test]
    async fn query_filters_sorts_and_pages() {
        let (ctx, _a, _d) = test_ctx();
        put_submission(&ctx, "s-a", "e1", "2026-01-01T00:00:00Z");
        put_submission(&ctx, "s-b", "e2", "2026-01-02T00:00:00Z");
        put_submission(&ctx, "s-c", "e3", "2026-01-03T00:00:00Z");
        let res = ok(query(&ctx, json!({"sort": [{"property": "sentAt", "isAscending": false}], "calculateTotal": true})).await);
        assert_eq!(res["ids"], json!(["s-c", "s-b", "s-a"]));
        assert_eq!(res["total"], json!(3));
        assert_eq!(res["canCalculateChanges"], json!(false));
        let res = ok(query(&ctx, json!({"filter": {"after": "2026-01-02T00:00:00Z"}})).await);
        assert_eq!(res["ids"], json!(["s-b", "s-c"]));
        assert!(res.get("total").is_none());
        let res = ok(query(&ctx, json!({"filter": {"before": "2026-01-02T00:00:00Z"}})).await);
        assert_eq!(res["ids"], json!(["s-a"]));
        let res = ok(query(&ctx, json!({"filter": {"operator": "NOT", "conditions": [{"emailIds": ["e2"]}]}})).await);
        assert_eq!(res["ids"], json!(["s-a", "s-c"]));
        let res = ok(query(&ctx, json!({"filter": {"threadIds": ["t-e3"], "undoStatus": "final", "identityIds": ["identity-x"]}})).await);
        assert_eq!(res["ids"], json!(["s-c"]));
        let res = ok(query(&ctx, json!({"position": 1, "limit": 1})).await);
        assert_eq!(res["ids"], json!(["s-b"]));
        let res = ok(query(&ctx, json!({"position": -1})).await);
        assert_eq!(res["ids"], json!(["s-c"]));
        let res = ok(query(&ctx, json!({"anchor": "s-b", "anchorOffset": 1, "limit": 5})).await);
        assert_eq!(res["ids"], json!(["s-c"]));
        assert_eq!(err_kind(query(&ctx, json!({"anchor": "zz"})).await), "anchorNotFound");
    }

    #[tokio::test]
    async fn query_refuses_unknown_filters_and_sorts() {
        let (ctx, _a, _d) = test_ctx();
        assert_eq!(err_kind(query(&ctx, json!({"filter": {"colour": "red"}})).await), "unsupportedFilter");
        assert_eq!(
            err_kind(query(&ctx, json!({"sort": [{"property": "size"}]})).await),
            "unsupportedSort"
        );
        assert_eq!(err_kind(query(&ctx, json!({"limit": -1})).await), "invalidArguments");
    }

    #[tokio::test]
    async fn query_changes_cannot_be_calculated() {
        let (ctx, _a, _d) = test_ctx();
        assert_eq!(
            err_kind(query_changes(&ctx, json!({"sinceQueryState": "0"})).await),
            "cannotCalculateChanges"
        );
    }

    #[tokio::test]
    async fn set_updates_are_refused_per_object() {
        let (ctx, _a, _d) = test_ctx();
        put_submission(&ctx, "s1", "e1", "2026-01-01T00:00:00Z");
        let args = json!({"update": {
            "s1": {"undoStatus": "canceled"},
            "ghost": {"undoStatus": "canceled"},
            "s1b": {"undoStatus": "final"},
        }});
        let res = ok(set(&ctx, args, &mut HashMap::new()).await);
        assert_eq!(res["notUpdated"]["s1"]["type"], json!("cannotUnsendSubmission"));
        assert_eq!(res["notUpdated"]["ghost"]["type"], json!("notFound"));
        assert_eq!(res["updated"], Value::Null);
        put_submission(&ctx, "s2", "e2", "2026-01-01T00:00:00Z");
        let args = json!({"update": {"s2": {"undoStatus": "final"}, "s1": {"emailId": "x"}}});
        let res = ok(set(&ctx, args, &mut HashMap::new()).await);
        assert_eq!(res["notUpdated"]["s2"]["type"], json!("invalidProperties"));
        assert_eq!(res["notUpdated"]["s1"]["properties"], json!(["emailId"]));
    }

    #[tokio::test]
    async fn set_destroys_a_kept_submission_and_reports_unknown_ones() {
        let (ctx, _a, _d) = test_ctx();
        put_submission(&ctx, "s1", "e1", "2026-01-01T00:00:00Z");
        let res = ok(set(&ctx, json!({"destroy": ["s1", "ghost"]}), &mut HashMap::new()).await);
        assert_eq!(res["destroyed"], json!(["s1"]));
        assert_eq!(res["notDestroyed"]["ghost"]["type"], json!("notFound"));
        assert!(ctx.db.jmap_submission_get("s1").unwrap().is_none());
    }

    #[tokio::test]
    async fn set_checks_if_in_state() {
        let (ctx, _a, _d) = test_ctx();
        assert_eq!(
            err_kind(set(&ctx, json!({"ifInState": "9"}), &mut HashMap::new()).await),
            "stateMismatch"
        );
        assert!(set(&ctx, json!({"ifInState": "0"}), &mut HashMap::new()).await.is_ok());
    }

    #[tokio::test]
    async fn set_needs_an_identity_id() {
        let (ctx, _a, _d) = test_ctx();
        add_msg(&ctx, "e1");
        for sub in [json!({"emailId": "e1"}), json!({"emailId": "e1", "identityId": ""})] {
            let res = ok(set(&ctx, json!({"create": {"c1": sub}}), &mut HashMap::new()).await);
            assert_eq!(res["notCreated"]["c1"]["type"], json!("invalidProperties"));
            assert_eq!(res["notCreated"]["c1"]["properties"], json!(["identityId"]));
        }
    }

    #[tokio::test]
    async fn set_refuses_unknown_properties_and_a_delayed_send() {
        let (ctx, account, _d) = test_ctx();
        add_msg(&ctx, "e1");
        let identity = format!("identity-{}", account);
        let future = (chrono::Utc::now() + chrono::Duration::hours(1)).format(UTC_DATE_FORMAT).to_string();
        let args = json!({"create": {
            "c1": {"emailId": "e1", "identityId": identity, "colour": "red"},
            "c2": {"emailId": "e1", "identityId": identity, "sendAt": future},
            "c3": {"emailId": "e1", "identityId": identity, "sendAt": "soon"},
        }});
        let res = ok(set(&ctx, args, &mut HashMap::new()).await);
        assert_eq!(res["notCreated"]["c1"]["properties"], json!(["colour"]));
        assert_eq!(res["notCreated"]["c2"]["properties"], json!(["sendAt"]));
        assert_eq!(res["notCreated"]["c3"]["properties"], json!(["sendAt"]));
    }

    #[tokio::test]
    async fn set_lets_a_past_send_at_through_to_the_send() {
        let (ctx, account, _d) = test_ctx();
        add_msg(&ctx, "e1");
        let args = json!({"create": {"c1": {
            "emailId": "e1",
            "identityId": format!("identity-{}", account),
            "sendAt": "2020-01-01T00:00:00Z",
        }}});
        let res = ok(set(&ctx, args, &mut HashMap::new()).await);
        assert_eq!(res["notCreated"]["c1"]["type"], json!("forbiddenToSend"));
    }

    #[tokio::test]
    async fn set_refuses_a_from_address_the_user_does_not_own() {
        let (ctx, account, _d) = test_ctx();
        ctx.db
            .upsert_cached_message("e1", "drafts", Some("S"), Some("Mallory <mallory@example.test>"), Some("to@x.com"), Some("2026-01-01T00:00:00Z"), 10, Some("body"), Some("{}"))
            .unwrap();
        let args = json!({"create": {"c1": {"emailId": "e1", "identityId": format!("identity-{}", account)}}});
        let res = ok(set(&ctx, args, &mut HashMap::new()).await);
        assert_eq!(res["notCreated"]["c1"]["type"], json!("forbiddenFrom"));
    }

    #[test]
    fn forbidden_from_accepts_the_users_addresses_in_any_form() {
        let own = vec!["tester@aster.test".to_string(), "shop@example.test".to_string()];
        assert!(!forbidden_from(Some("Tester <TESTER@aster.test>"), &own));
        assert!(!forbidden_from(Some("shop@example.test"), &own));
        assert!(forbidden_from(Some("other@example.test"), &own));
        assert!(!forbidden_from(None, &own));
        assert!(!forbidden_from(Some(""), &own));
    }

    async fn ctx_with_disabled_sender(primary_disabled: bool) -> (Arc<JmapContext>, String, tempfile::TempDir) {
        use crate::auth::session::{SendIdentity, SendIdentityKind};
        let (ctx, account, dir) = test_ctx();
        let app = axum::Router::new()
            .route(
                "/addresses/v1/aliases/sending-blocks",
                axum::routing::get(move || async move { axum::Json(json!({"primary": primary_disabled})) }),
            )
            .route(
                "/settings/v1/encryption",
                axum::routing::get(|| async { axum::Json(json!({"require_encryption": false})) }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        ctx.session.write().await.send_identities = vec![SendIdentity {
            address: "tester@aster.test".to_string(),
            auth_hash_b64: None,
            display_name: None,
            kind: SendIdentityKind::Primary,
            enabled: true,
            sending_disabled: true,
            sender_id: "primary".to_string(),
        }];
        let ctx = JmapContext::new(
            ctx.session.clone(),
            ctx.db.clone(),
            Arc::new(crate::api_client::ApiClient::new_with_base_url(&format!("http://127.0.0.1:{}", port))),
            ctx.broadcaster.clone(),
        );
        (ctx, account, dir)
    }

    #[tokio::test]
    async fn set_refuses_an_identity_that_may_not_send() {
        let (ctx, account, _d) = ctx_with_disabled_sender(true).await;
        add_msg(&ctx, "e1");
        let args = json!({"create": {"c1": {"emailId": "e1", "identityId": format!("identity-{}", account)}}});
        let res = ok(set(&ctx, args, &mut HashMap::new()).await);
        assert_eq!(res["notCreated"]["c1"]["type"], json!("forbiddenToSend"));
        assert_eq!(res["notCreated"]["c1"]["description"], json!("sending is disabled for this identity"));
    }

    #[tokio::test]
    async fn set_reads_the_current_sending_status_of_an_identity() {
        let (ctx, account, _d) = ctx_with_disabled_sender(false).await;
        ctx.db
            .upsert_cached_message("e1", "drafts", Some("S"), Some("other@example.test"), Some("to@x.com"), Some("2026-01-01T00:00:00Z"), 10, Some("body"), Some("{}"))
            .unwrap();
        let args = json!({"create": {"c1": {"emailId": "e1", "identityId": format!("identity-{}", account)}}});
        let res = ok(set(&ctx, args, &mut HashMap::new()).await);
        assert_eq!(res["notCreated"]["c1"]["type"], json!("forbiddenFrom"));
        assert!(!ctx.session.read().await.is_sending_disabled("tester@aster.test"));
    }

    #[test]
    fn the_stored_envelope_lists_every_recipient_once() {
        let body = json!({"to": ["Bob <bob@example.test>"], "cc": ["bob@example.test", "cy@example.test"], "bcc": ["hidden@example.test"]});
        let envelope = envelope_json("tester@aster.test", &body);
        assert_eq!(envelope["mailFrom"], json!({"email": "tester@aster.test", "parameters": null}));
        let rcpt: Vec<&str> = envelope["rcptTo"].as_array().unwrap().iter().map(|r| r["email"].as_str().unwrap()).collect();
        assert_eq!(rcpt, ["bob@example.test", "cy@example.test", "hidden@example.test"]);
    }

    #[test]
    fn a_resubmission_gets_its_own_id_and_still_names_its_email() {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        rt.block_on(async {
            let (ctx, _a, _d) = test_ctx();
            put_submission(&ctx, "submission-e1", "e1", "2026-01-01T00:00:00Z");
            let second = fresh_submission_id(&ctx, "e1");
            assert_eq!(second, "submission-e1-2");
            put_submission(&ctx, &second, "e1", "2026-01-02T00:00:00Z");
            assert_eq!(fresh_submission_id(&ctx, "e1"), "submission-e1-3");
            assert_eq!(email_id_of_submission(&ctx, &second).as_deref(), Some("e1"));
            assert_eq!(email_id_of_submission(&ctx, "submission-zz").as_deref(), Some("zz"));
            assert_eq!(email_id_of_submission(&ctx, "other"), None);
        });
    }

    #[test]
    fn send_at_is_a_utc_date() {
        let now = utc_now();
        assert!(now.ends_with('Z') && !now.contains('+') && !now.contains('.'), "{}", now);
        assert!(chrono::DateTime::parse_from_rfc3339(&now).is_ok());
    }

    #[tokio::test]
    async fn follow_up_uses_the_email_a_submission_was_kept_for() {
        let (ctx, account, _d) = test_ctx();
        add_msg(&ctx, "e1");
        put_submission(&ctx, "submission-e1-2", "e1", "2026-01-01T00:00:00Z");
        let args = json!({
            "create": {"c1": {"emailId": "e1"}},
            "onSuccessDestroyEmail": ["#c1"],
        });
        let result = json!({"accountId": account, "created": {"c1": {"id": "submission-e1-2"}}});
        let done = on_success_email_set(&ctx, &args, &result).await.unwrap().unwrap();
        let touched = done["destroyed"].as_array().unwrap().len()
            + done["notDestroyed"]["e1"].as_object().map(|_| 1).unwrap_or(0);
        assert_eq!(touched, 1);
    }

    #[tokio::test]
    async fn clearing_draft_alone_files_a_sent_draft() {
        let (ctx, _account, _d) = test_ctx();
        add_msg(&ctx, "e7");
        for patch in [
            json!({"keywords/$draft": null}),
            json!({"/keywords/$draft": false}),
            json!({"keywords": {"$seen": true}}),
        ] {
            assert!(files_draft_as_sent(&ctx, "e7", &patch), "{}", patch);
        }
        for patch in [
            json!({"keywords/$draft": true}),
            json!({"keywords": {"$draft": true}}),
            json!({"keywords/$draft": null, "mailboxIds/mbx_archive": true}),
            json!({"keywords/$seen": true}),
        ] {
            assert!(!files_draft_as_sent(&ctx, "e7", &patch), "{}", patch);
        }
    }

    #[tokio::test]
    async fn get_wrong_account_rejected() {
        let (ctx, _a, _d) = test_ctx();
        assert_eq!(
            err_kind(get(&ctx, json!({"accountId": "nope"})).await),
            "accountNotFound"
        );
    }

    #[tokio::test]
    async fn set_missing_email_id_invalid_properties() {
        let (ctx, _a, _d) = test_ctx();
        let args = json!({"create": {"c1": {"identityId": "x"}}});
        let res = ok(set(&ctx, args, &mut HashMap::new()).await);
        let entry = &res["notCreated"]["c1"];
        assert_eq!(entry["type"], json!("invalidProperties"));
        assert_eq!(entry["properties"], json!(["emailId"]));
    }

    #[tokio::test]
    async fn set_email_not_found() {
        let (ctx, _a, _d) = test_ctx();
        let args = json!({"create": {"c1": {"emailId": "ghost"}}});
        let res = ok(set(&ctx, args, &mut HashMap::new()).await);
        assert_eq!(res["notCreated"]["c1"]["type"], json!("invalidProperties"));
        assert_eq!(res["notCreated"]["c1"]["description"], json!("email not found"));
    }

    #[tokio::test]
    async fn set_unknown_identity_rejected() {
        let (ctx, _a, _d) = test_ctx();
        add_msg(&ctx, "e1");
        let args = json!({"create": {"c1": {"emailId": "e1", "identityId": "identity-bogus"}}});
        let res = ok(set(&ctx, args, &mut HashMap::new()).await);
        assert_eq!(res["notCreated"]["c1"]["type"], json!("invalidProperties"));
        assert_eq!(res["notCreated"]["c1"]["properties"], json!(["identityId"]));
    }

    #[tokio::test]
    async fn set_empty_create_is_noop() {
        let (ctx, _a, _d) = test_ctx();
        let res = ok(set(&ctx, json!({}), &mut HashMap::new()).await);
        assert!(res["created"].as_object().unwrap().is_empty());
        assert!(res["notCreated"].as_object().unwrap().is_empty());
        assert_eq!(res["destroyed"], json!([]));
    }

    #[tokio::test]
    async fn set_send_failure_maps_to_forbidden() {
        let (ctx, account, _d) = test_ctx();
        add_msg(&ctx, "e2");
        let identity = format!("identity-{}", account);
        let args = json!({"create": {"c1": {"emailId": "e2", "identityId": identity}}});
        let res = ok(set(&ctx, args, &mut HashMap::new()).await);
        assert_eq!(res["notCreated"]["c1"]["type"], json!("forbiddenToSend"));
    }
    fn envelope_of(rcpt: &[&str]) -> Vec<String> {
        rcpt.iter().map(|a| a.to_string()).collect()
    }

    fn sub_with_envelope(mail_from: Value, rcpt_to: Value) -> Value {
        json!({"envelope": {"mailFrom": mail_from, "rcptTo": rcpt_to}})
    }

    #[test]
    fn envelope_keeps_the_header_recipients_and_adds_the_rest_as_bcc() {
        let mut body = json!({"to": ["a@x.com"], "cc": ["Carol <c@x.com>"]});
        apply_envelope(&mut body, &envelope_of(&["A@X.com", "c@x.com", "secret@y.com"])).unwrap();
        assert_eq!(body["to"], json!(["a@x.com"]));
        assert_eq!(body["cc"], json!(["Carol <c@x.com>"]));
        assert_eq!(body["bcc"], json!(["secret@y.com"]));
    }

    #[test]
    fn envelope_that_leaves_out_a_header_recipient_is_refused() {
        for (to, cc) in [
            (json!(["a@x.com", "gone@x.com"]), json!([])),
            (json!(["gone@x.com"]), json!([])),
            (json!(["a@x.com"]), json!(["gone@x.com"])),
            (json!(["Gone <gone@x.com>"]), json!([])),
        ] {
            let mut body = json!({"to": to, "cc": cc});
            let before = body.clone();
            let err = apply_envelope(&mut body, &envelope_of(&["a@x.com", "other@y.com"])).unwrap_err();
            assert_eq!(err["type"], json!("invalidProperties"));
            assert_eq!(err["properties"], json!(["envelope/rcptTo"]));
            assert_eq!(body, before);
        }
    }

    #[test]
    fn envelope_never_sends_to_an_empty_header_list_by_pruning() {
        let mut body = json!({"to": ["a@x.com"]});
        assert!(apply_envelope(&mut body, &envelope_of(&["b@x.com"])).is_err());
        assert_eq!(body["to"], json!(["a@x.com"]));
    }

    #[test]
    fn envelope_keeps_a_bcc_from_the_message_and_does_not_repeat_it() {
        let mut body = json!({"to": ["a@x.com"], "bcc": ["Hidden <h@x.com>"]});
        apply_envelope(&mut body, &envelope_of(&["a@x.com", "H@X.COM"])).unwrap();
        assert_eq!(body["to"], json!(["a@x.com"]));
        assert_eq!(body["bcc"], json!(["Hidden <h@x.com>"]));
        assert!(body.get("cc").is_none());
    }

    #[test]
    fn envelope_drops_a_stored_bcc_it_does_not_list() {
        let mut body = json!({"to": ["a@x.com"], "bcc": ["dropped@x.com", "kept@x.com"]});
        apply_envelope(&mut body, &envelope_of(&["a@x.com", "kept@x.com"])).unwrap();
        assert_eq!(body["bcc"], json!(["kept@x.com"]));
        let mut only_to = json!({"to": ["a@x.com"], "bcc": ["dropped@x.com"]});
        apply_envelope(&mut only_to, &envelope_of(&["a@x.com"])).unwrap();
        assert!(only_to.get("bcc").is_none());
    }

    #[test]
    fn envelope_does_not_copy_a_header_recipient_into_bcc() {
        let mut body = json!({"to": ["a@x.com", "A@x.com"], "cc": ["c@x.com"], "bcc": ["c@x.com", "a@x.com"]});
        apply_envelope(&mut body, &envelope_of(&["a@x.com", "c@x.com"])).unwrap();
        assert_eq!(body["to"], json!(["a@x.com", "A@x.com"]));
        assert_eq!(body["cc"], json!(["c@x.com"]));
        assert!(body.get("bcc").is_none());
    }

    #[test]
    fn envelope_alone_can_address_a_message_without_header_recipients() {
        let mut body = json!({"to": []});
        apply_envelope(&mut body, &envelope_of(&["x@y.com", "z@y.com"])).unwrap();
        assert_eq!(body["to"], json!([]));
        assert_eq!(body["bcc"], json!(["x@y.com", "z@y.com"]));
        assert!(has_recipients(&body));
        assert!(!has_recipients(&json!({"to": []})));
    }

    #[test]
    fn parse_envelope_reads_sender_and_recipients() {
        let sub = sub_with_envelope(
            json!({"email": "me@x.com", "parameters": null}),
            json!([{"email": "a@x.com"}, {"email": "A@x.com", "parameters": {}}, {"email": "b@y.com"}, {"email": "a@x.com"}]),
        );
        let envelope = parse_envelope(&sub).unwrap().unwrap();
        assert_eq!(envelope.mail_from, "me@x.com");
        assert_eq!(envelope.rcpt_to, vec!["a@x.com", "b@y.com"]);
        assert!(parse_envelope(&json!({})).unwrap().is_none());
        assert!(parse_envelope(&json!({"envelope": null})).unwrap().is_none());
    }

    #[test]
    fn parse_envelope_needs_a_mail_from() {
        for envelope in [
            json!({"rcptTo": [{"email": "a@x.com"}]}),
            json!({"mailFrom": null, "rcptTo": [{"email": "a@x.com"}]}),
            json!({"mailFrom": "me@x.com", "rcptTo": [{"email": "a@x.com"}]}),
            json!({"mailFrom": {}, "rcptTo": [{"email": "a@x.com"}]}),
        ] {
            let err = parse_envelope(&json!({"envelope": envelope})).err().unwrap();
            assert_eq!(err["type"], json!("invalidProperties"));
            assert_eq!(err["properties"], json!(["envelope/mailFrom"]));
        }
        let err = parse_envelope(&json!({"envelope": "x"})).err().unwrap();
        assert_eq!(err["properties"], json!(["envelope"]));
    }

    #[test]
    fn parse_envelope_refuses_an_empty_rcpt_to_as_no_recipients() {
        let err = parse_envelope(&sub_with_envelope(json!({"email": "me@x.com"}), json!([]))).err().unwrap();
        assert_eq!(err["type"], json!("noRecipients"));
        for rcpt in [json!(null), json!("a@x.com"), json!([{}]), json!(["a@x.com"]), json!([{"email": 5}])] {
            let err = parse_envelope(&sub_with_envelope(json!({"email": "me@x.com"}), rcpt)).err().unwrap();
            assert_eq!(err["properties"], json!(["envelope/rcptTo"]));
        }
    }

    const BAD_ADDRESSES: &[&str] = &[
        "",
        "nobody",
        "a@b",
        "a b@x.com",
        " a@x.com",
        "a@x.com ",
        "a@x.com\r\nRCPT TO:<evil@x.com>",
        "a@x.com\n",
        "a@x.com\r",
        "a@x\0.com",
        "a\0@x.com",
        "<a@x.com>",
        "a@x.com>",
        "a<b@x.com",
        "a@@x.com",
        "a@x@y.com",
        "@x.com",
        "a@",
        "a@.x.com",
        "a@x..com",
        "a@x.com.",
        "a@-x.com",
        "a@x-.com",
        "a@[127.0.0.1]",
        "a,b@x.com",
        "a;b@x.com",
        "a:b@x.com",
        "a\"b@x.com",
        "a(b)@x.com",
        "a\\b@x.com",
        "a@x_y.com",
        "a\t@x.com",
        "a@x.com\u{2028}",
    ];

    #[test]
    fn envelope_addresses_with_control_or_special_characters_are_refused() {
        for bad in BAD_ADDRESSES {
            assert!(!valid_envelope_address(bad), "{:?}", bad);
        }
        let long_local = format!("{}@x.com", "a".repeat(MAX_LOCAL_PART_CHARS + 1));
        assert!(!valid_envelope_address(&long_local));
        let long_label = format!("a@{}.com", "b".repeat(MAX_DOMAIN_LABEL_CHARS + 1));
        assert!(!valid_envelope_address(&long_label));
        let long_total = format!("a@{}.com", vec!["b".repeat(60); 5].join("."));
        assert!(long_total.len() > MAX_ADDRESS_CHARS);
        assert!(!valid_envelope_address(&long_total));
        for good in ["a@x.com", "first.last+tag@sub.example.co", "A-B_c@x-y.org", "j\u{f6}rg@m\u{fc}nchen.de"] {
            assert!(valid_envelope_address(good), "{:?}", good);
        }
        let max_local = format!("{}@x.com", "a".repeat(MAX_LOCAL_PART_CHARS));
        assert!(valid_envelope_address(&max_local));
    }

    #[test]
    fn parse_envelope_refuses_a_mail_from_with_injected_characters() {
        for bad in BAD_ADDRESSES {
            let sub = sub_with_envelope(json!({"email": bad}), json!([{"email": "a@x.com"}]));
            let err = parse_envelope(&sub).err().unwrap();
            assert_eq!(err["properties"], json!(["envelope/mailFrom"]), "{:?}", bad);
        }
    }

    #[test]
    fn parse_envelope_lists_every_invalid_recipient() {
        let sub = sub_with_envelope(
            json!({"email": "me@x.com"}),
            json!([{"email": "ok@x.com"}, {"email": "a@x.com\r\nDATA"}, {"email": "<b@x.com>"}]),
        );
        let err = parse_envelope(&sub).err().unwrap();
        assert_eq!(err["type"], json!("invalidRecipients"));
        assert_eq!(err["invalidRecipients"], json!(["a@x.com\r\nDATA", "<b@x.com>"]));
    }

    #[test]
    fn parse_envelope_refuses_smtp_parameters() {
        let sub = sub_with_envelope(json!({"email": "me@x.com", "parameters": {"BODY": "8BITMIME"}}), json!([{"email": "a@x.com"}]));
        assert_eq!(parse_envelope(&sub).err().unwrap()["properties"], json!(["envelope/mailFrom"]));
        let sub = sub_with_envelope(json!({"email": "me@x.com"}), json!([{"email": "a@x.com", "parameters": {"NOTIFY": "NEVER"}}]));
        assert_eq!(parse_envelope(&sub).err().unwrap()["properties"], json!(["envelope/rcptTo"]));
    }

    #[test]
    fn parse_envelope_caps_the_recipient_count() {
        let many: Vec<Value> = (0..=MAX_RCPT_TO).map(|i| json!({"email": format!("r{}@x.com", i)})).collect();
        let err = parse_envelope(&sub_with_envelope(json!({"email": "me@x.com"}), json!(many))).err().unwrap();
        assert_eq!(err["type"], json!("tooManyRecipients"));
        assert_eq!(err["maxRecipients"], json!(MAX_RCPT_TO));
        let mut repeated: Vec<Value> = (0..MAX_RCPT_TO).map(|i| json!({"email": format!("r{}@x.com", i)})).collect();
        repeated.push(json!({"email": "R0@X.COM"}));
        let envelope = parse_envelope(&sub_with_envelope(json!({"email": "me@x.com"}), json!(repeated))).unwrap().unwrap();
        assert_eq!(envelope.rcpt_to.len(), MAX_RCPT_TO);
    }

    #[test]
    fn parse_envelope_refuses_an_oversized_rcpt_to_list_before_scanning_it() {
        let flood: Vec<Value> = (0..=MAX_RCPT_TO_ENTRIES).map(|_| json!({"email": "same@x.com"})).collect();
        let err = parse_envelope(&sub_with_envelope(json!({"email": "me@x.com"}), json!(flood))).err().unwrap();
        assert_eq!(err["type"], json!("tooManyRecipients"));
        let duplicates: Vec<Value> = (0..MAX_RCPT_TO_ENTRIES).map(|_| json!({"email": "same@x.com"})).collect();
        let envelope = parse_envelope(&sub_with_envelope(json!({"email": "me@x.com"}), json!(duplicates))).unwrap().unwrap();
        assert_eq!(envelope.rcpt_to, vec!["same@x.com".to_string()]);
    }

    #[tokio::test]
    async fn set_refuses_a_mail_from_that_is_not_the_identity() {
        let (ctx, account, _d) = test_ctx();
        add_msg(&ctx, "e3");
        let args = json!({"create": {"c1": {
            "emailId": "e3",
            "identityId": format!("identity-{}", account),
            "envelope": {"mailFrom": {"email": "someone@else.com"}, "rcptTo": [{"email": "to@x.com"}, {"email": "two@y.com"}]},
        }}});
        let res = ok(set(&ctx, args, &mut HashMap::new()).await);
        assert_eq!(res["notCreated"]["c1"]["type"], json!("forbiddenMailFrom"));
    }

    #[tokio::test]
    async fn set_refuses_bad_envelopes_before_sending() {
        let (ctx, account, _d) = test_ctx();
        add_msg(&ctx, "e3");
        let identity = format!("identity-{}", account);
        let cases = [
            (json!({"mailFrom": {"email": "tester@aster.test"}, "rcptTo": []}), "noRecipients"),
            (json!({"mailFrom": {"email": "tester@aster.test"}, "rcptTo": [{"email": "to@x.com"}]}), "invalidProperties"),
            (json!({"mailFrom": {"email": "tester@aster.test\r\n"}, "rcptTo": [{"email": "to@x.com"}]}), "invalidProperties"),
            (json!({"mailFrom": {"email": "tester@aster.test"}, "rcptTo": [{"email": "x@y.com>"}]}), "invalidRecipients"),
            (json!({"rcptTo": [{"email": "to@x.com"}, {"email": "two@y.com"}]}), "invalidProperties"),
        ];
        for (envelope, kind) in cases {
            let args = json!({"create": {"c1": {"emailId": "e3", "identityId": identity, "envelope": envelope}}});
            let res = ok(set(&ctx, args, &mut HashMap::new()).await);
            assert_eq!(res["notCreated"]["c1"]["type"], json!(kind), "{}", envelope);
        }
        assert_eq!(ctx.db.jmap_state_get("EmailSubmission").unwrap_or(0), 0);
    }

    #[tokio::test]
    async fn set_refuses_a_message_without_recipients() {
        let (ctx, account, _d) = test_ctx();
        ctx.db
            .upsert_cached_message("e0", "drafts", Some("S"), Some("tester@aster.test"), None, Some("2026-01-01T00:00:00Z"), 1, Some("b"), Some("{}"))
            .unwrap();
        let args = json!({"create": {"c1": {"emailId": "e0", "identityId": format!("identity-{}", account)}}});
        let res = ok(set(&ctx, args, &mut HashMap::new()).await);
        assert_eq!(res["notCreated"]["c1"]["type"], json!("noRecipients"));
    }

    #[tokio::test]
    async fn set_resolves_an_email_made_earlier_in_the_request() {
        let (ctx, account, _d) = test_ctx();
        add_msg(&ctx, "e4");
        let mut made = HashMap::new();
        made.insert("m".to_string(), "e4".to_string());
        let args = json!({"create": {"c1": {"emailId": "#m", "identityId": format!("identity-{}", account), "envelope": {"mailFrom": {"email": "x"}, "rcptTo": []}}}});
        let res = ok(set(&ctx, args, &mut made).await);
        assert_eq!(res["notCreated"]["c1"]["properties"], json!(["envelope/mailFrom"]));
    }

    #[test]
    fn email_id_of_resolves_creation_references_only() {
        let mut made = HashMap::new();
        made.insert("m".to_string(), "e4".to_string());
        assert_eq!(email_id_of(&json!({"emailId": "#m"}), &made).unwrap(), "e4");
        assert_eq!(email_id_of(&json!({"emailId": "m"}), &made).unwrap(), "m");
        assert_eq!(email_id_of(&json!({"emailId": "e9"}), &made).unwrap(), "e9");
        for sub in [json!({"emailId": "#nope"}), json!({"emailId": "#"}), json!({"emailId": ""}), json!({}), json!({"emailId": 4})] {
            let err = email_id_of(&sub, &made).unwrap_err();
            assert_eq!(err["type"], json!("invalidProperties"));
            assert_eq!(err["properties"], json!(["emailId"]));
        }
    }

    #[tokio::test]
    async fn set_never_treats_an_unresolved_reference_as_a_literal_id() {
        let (ctx, account, _d) = test_ctx();
        add_msg(&ctx, "#ghost");
        let args = json!({"create": {"c1": {"emailId": "#ghost", "identityId": format!("identity-{}", account)}}});
        let res = ok(set(&ctx, args, &mut HashMap::new()).await);
        assert_eq!(res["notCreated"]["c1"]["type"], json!("invalidProperties"));
        assert_eq!(res["notCreated"]["c1"]["properties"], json!(["emailId"]));
        assert!(res["notCreated"]["c1"]["description"].as_str().unwrap().contains("creation id"));
    }

    #[tokio::test]
    async fn set_uses_a_literal_email_id_as_given() {
        let (ctx, account, _d) = test_ctx();
        add_msg(&ctx, "e10");
        let mut made = HashMap::new();
        made.insert("e10".to_string(), "elsewhere".to_string());
        let args = json!({"create": {"c1": {"emailId": "e10", "identityId": format!("identity-{}", account), "envelope": {"mailFrom": {"email": "other@aster.test"}, "rcptTo": [{"email": "to@x.com"}, {"email": "two@y.com"}]}}}});
        let res = ok(set(&ctx, args, &mut made).await);
        assert_eq!(res["notCreated"]["c1"]["type"], json!("forbiddenMailFrom"));
    }

    #[tokio::test]
    async fn set_refuses_malformed_on_success_arguments_before_sending() {
        let (ctx, account, _d) = test_ctx();
        add_msg(&ctx, "e1");
        for extra in [
            json!({"onSuccessUpdateEmail": ["#c1"]}),
            json!({"onSuccessDestroyEmail": {"#c1": true}}),
            json!({"onSuccessDestroyEmail": [1]}),
        ] {
            let mut args = json!({"create": {"c1": {"emailId": "e1", "identityId": format!("identity-{}", account)}}});
            for (k, v) in extra.as_object().unwrap() {
                args[k] = v.clone();
            }
            assert_eq!(err_kind(set(&ctx, args, &mut HashMap::new()).await), "invalidArguments");
        }
    }

    #[tokio::test]
    async fn no_follow_up_without_on_success_arguments() {
        let (ctx, _a, _d) = test_ctx();
        let args = json!({"create": {"c1": {"emailId": "e1"}}});
        let result = json!({"accountId": "a", "created": {"c1": {"id": "submission-e1"}}});
        assert!(on_success_email_set(&ctx, &args, &result).await.is_none());
    }

    #[tokio::test]
    async fn follow_up_skips_submissions_that_were_not_created() {
        let (ctx, _a, _d) = test_ctx();
        add_msg(&ctx, "e5");
        let args = json!({
            "create": {"c1": {"emailId": "e5"}},
            "onSuccessDestroyEmail": ["#c1"],
        });
        let result = json!({"accountId": "a", "created": {}, "notCreated": {"c1": {"type": "forbiddenToSend"}}});
        assert!(on_success_email_set(&ctx, &args, &result).await.is_none());
        assert!(ctx.db.get_cached_message("e5").unwrap().is_some());
    }

    #[tokio::test]
    async fn follow_up_applies_a_patch_to_the_submitted_email() {
        let (ctx, account, _d) = test_ctx();
        add_msg(&ctx, "e6");
        let args = json!({
            "create": {"c1": {"emailId": "e6"}},
            "onSuccessUpdateEmail": {"#c1": {"keywords/$seen": true}},
        });
        let result = json!({"accountId": account, "created": {"c1": {"id": "submission-e6"}}});
        let done = on_success_email_set(&ctx, &args, &result).await.unwrap().unwrap();
        assert_eq!(done["notUpdated"]["e6"]["type"], json!("serverFail"));
        assert_eq!(done["destroyed"], json!([]));
        assert!(done["notDestroyed"].as_object().map(|m| m.is_empty()).unwrap_or(true));
    }

    #[tokio::test]
    async fn the_patch_that_files_a_sent_draft_is_recognised() {
        let (ctx, _account, _d) = test_ctx();
        add_msg(&ctx, "e7");
        for patch in [
            json!({"mailboxIds/mbx_drafts": null, "mailboxIds/mbx_sent": true, "keywords/$draft": null}),
            json!({"/mailboxIds/mbx_drafts": false, "/mailboxIds/mbx_sent": true}),
            json!({"mailboxIds": {"mbx_sent": true}}),
        ] {
            assert!(files_draft_as_sent(&ctx, "e7", &patch), "{}", patch);
        }
    }

    #[tokio::test]
    async fn other_patches_are_not_taken_for_filing_a_sent_draft() {
        let (ctx, _account, _d) = test_ctx();
        add_msg(&ctx, "e7");
        for patch in [
            json!({"keywords/$seen": true}),
            json!({"mailboxIds/mbx_sent": true}),
            json!({"mailboxIds/mbx_drafts": null}),
            json!({"mailboxIds/mbx_drafts": null, "mailboxIds/mbx_archive": true}),
            json!({"mailboxIds": {"mbx_archive": true}}),
            json!({"mailboxIds": {"mbx_sent": true, "mbx_archive": true}}),
            json!({"mailboxIds": {"mbx_ghost": true}}),
            json!("not an object"),
        ] {
            assert!(!files_draft_as_sent(&ctx, "e7", &patch), "{}", patch);
        }
    }

    #[tokio::test]
    async fn a_message_outside_drafts_is_never_taken_for_a_sent_draft() {
        let (ctx, _account, _d) = test_ctx();
        ctx.db
            .upsert_cached_message("e7", "inbox", Some("Subj"), Some("a@b.com"), Some("to@x.com"), Some("2026-01-01T00:00:00Z"), 10, Some("body"), Some("{}"))
            .unwrap();
        let patch = json!({"mailboxIds/mbx_drafts": null, "mailboxIds/mbx_sent": true});
        assert!(!files_draft_as_sent(&ctx, "e7", &patch));
        assert!(!files_draft_as_sent(&ctx, "missing", &patch));
    }

    async fn submit_with_setting(
        setting: Option<bool>,
        recipients: &str,
        body: &str,
    ) -> (Value, Vec<Value>) {
        let backend = crate::smtp::encryption_setting::test_support::send_backend(setting).await;
        let result = submit_to(&backend, recipients, body, 1).await.remove(0);
        (result, backend.sent())
    }

    async fn submit_to(
        backend: &crate::smtp::encryption_setting::test_support::SendBackend,
        recipients: &str,
        body: &str,
        times: usize,
    ) -> Vec<Value> {
        let (ctx, account, _d) = test_ctx();
        ctx.db
            .upsert_cached_message("s1", "drafts", Some("S"), Some("tester@aster.test"), Some(recipients), Some("2026-01-01T00:00:00Z"), 10, Some(body), Some("{}"))
            .unwrap();
        let ctx = Arc::new(JmapContext::new(
            ctx.session.clone(),
            ctx.db.clone(),
            backend.client(),
            ctx.broadcaster.clone(),
        ));
        let args = json!({
            "create": {"c1": {"emailId": "s1", "identityId": format!("identity-{}", account)}}
        });
        let mut results = Vec::new();
        for _ in 0..times {
            results.push(ok(set(&ctx, args.clone(), &mut HashMap::new()).await));
        }
        results
    }

    #[tokio::test]
    async fn a_submission_refused_for_a_recipient_key_says_why() {
        for code in ["RECIPIENT_KEY_WITHDRAWN", "RECIPIENT_KEY_UNUSABLE", "RECIPIENT_KEY_TOO_WEAK"] {
            let backend = crate::smtp::encryption_setting::test_support::send_backend(Some(false)).await;
            backend.refuse_next(code, "Ask to@x.com for a new key.");
            let results = submit_to(&backend, "to@x.com", "body", 1).await;
            let problem = &results[0]["notCreated"]["c1"];
            assert_eq!(problem["type"], "forbiddenToSend", "{code}");
            assert_eq!(problem["description"], "Ask to@x.com for a new key.");
            assert!(problem.get("mayHaveBeenSent").is_none(), "{problem}");
            assert_eq!(backend.accepted(), 0);
        }
    }

    #[tokio::test]
    async fn a_submission_can_be_retried_after_a_failed_recipient_lookup_and_goes_out_once() {
        let backend = crate::smtp::encryption_setting::test_support::send_backend(Some(false)).await;
        backend.refuse_next("ENCRYPTED_RECIPIENT_UNAVAILABLE", "Try to@x.com again later.");
        let results = submit_to(&backend, "to@x.com", "body", 2).await;
        let problem = &results[0]["notCreated"]["c1"];
        assert_eq!(problem["type"], "serverFail");
        assert_eq!(problem["description"], "Try to@x.com again later.");
        assert!(problem.get("mayHaveBeenSent").is_none(), "{problem}");
        assert!(results[1]["created"]["c1"].is_object(), "{:?}", results[1]);
        assert_eq!(backend.sent().len(), 2);
        assert_eq!(backend.accepted(), 1);
    }

    #[tokio::test]
    async fn an_outside_submission_is_refused_while_encryption_is_required() {
        for recipients in ["to@x.com", "Amy <amy@astermail.org>, Bob <to@x.com>"] {
            let (result, sent) = submit_with_setting(Some(true), recipients, "body").await;
            assert_eq!(result["notCreated"]["c1"]["type"], "forbiddenToSend");
            assert_eq!(
                result["notCreated"]["c1"]["description"],
                crate::error::ENCRYPTION_REQUIRED_TEXT
            );
            assert!(sent.is_empty(), "{:?}", sent);
        }
    }

    #[tokio::test]
    async fn an_outside_submission_can_be_retried_while_the_encryption_setting_is_unknown() {
        let (result, sent) = submit_with_setting(None, "to@x.com", "body").await;
        assert_eq!(result["notCreated"]["c1"]["type"], "serverFail");
        assert_eq!(
            result["notCreated"]["c1"]["description"],
            crate::error::ENCRYPTION_SETTING_UNKNOWN_TEXT
        );
        assert!(sent.is_empty(), "{:?}", sent);
    }

    #[tokio::test]
    async fn an_outside_submission_is_sent_while_encryption_is_optional() {
        let (result, sent) = submit_with_setting(Some(false), "to@x.com", "body").await;
        assert!(result["created"]["c1"].is_object(), "{:?}", result);
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0]["body"], "body");
        assert!(sent[0].get("external_pgp_bodies").is_none());
    }

    #[tokio::test]
    async fn an_encrypted_submission_carries_a_copy_for_each_bare_address() {
        let armor = crate::smtp::encryption_setting::test_support::armored(0xc1);
        let (result, sent) = submit_with_setting(Some(true), "Bob <Bob@x.com>", &armor).await;
        assert!(result["created"]["c1"].is_object(), "{:?}", result);
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0]["external_pgp_bodies"], json!({"bob@x.com": armor}));
    }

    #[tokio::test]
    async fn follow_up_destroys_only_when_asked() {
        let (ctx, account, _d) = test_ctx();
        add_msg(&ctx, "e8");
        let args = json!({
            "create": {"c1": {"emailId": "e8"}},
            "onSuccessUpdateEmail": {"#c1": {"keywords/$seen": true}},
            "onSuccessDestroyEmail": ["#c1", "#c1", "#unknown"],
        });
        let result = json!({"accountId": account, "created": {"c1": {"id": "submission-e8"}}});
        let done = on_success_email_set(&ctx, &args, &result).await.unwrap().unwrap();
        let touched = done["destroyed"].as_array().unwrap().len()
            + done["notDestroyed"].as_object().map(|m| m.len()).unwrap_or(0);
        assert_eq!(touched, 1);
        assert!(done["updated"].as_object().map(|m| m.is_empty()).unwrap_or(true));
        assert!(done["notUpdated"].as_object().map(|m| m.is_empty()).unwrap_or(true));
    }

    #[tokio::test]
    async fn follow_up_accepts_the_submission_id_as_the_key() {
        let (ctx, account, _d) = test_ctx();
        add_msg(&ctx, "e9");
        let args = json!({
            "create": {"c1": {"emailId": "e9"}},
            "onSuccessUpdateEmail": {"submission-e9": {"keywords/$seen": true}},
        });
        let result = json!({"accountId": account, "created": {"c1": {"id": "submission-e9"}}});
        let done = on_success_email_set(&ctx, &args, &result).await.unwrap().unwrap();
        assert!(done["notUpdated"]["e9"].is_object());
    }
}
