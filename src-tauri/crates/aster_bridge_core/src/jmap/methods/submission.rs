//
// Aster Communications Inc.
//
// Copyright (c) 2026 Aster Communications Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later
//
use std::collections::HashMap;
use std::sync::Arc;

use serde_json::{json, Value};

use crate::jmap::dispatcher::MethodError;
use crate::jmap::state::JmapContext;

fn strip_header_chars(s: &str) -> String {
    s.chars()
        .filter(|c| *c != '\r' && *c != '\n' && *c != '\0')
        .collect()
}

pub async fn get(ctx: &Arc<JmapContext>, args: Value) -> Result<Value, MethodError> {
    let account_id = ctx.require_account(&args).await?;
    let want = args
        .get("ids")
        .and_then(|v| v.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|v| v.as_str().map(|s| s.to_string()))
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    let state = ctx.db.jmap_state_get("EmailSubmission").unwrap_or(0);
    Ok(json!({
        "accountId": account_id,
        "state": state.to_string(),
        "list": [],
        "notFound": want,
    }))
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
    let stored = ctx.db.get_message_attachments(resolved_id).unwrap_or_default();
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
        let Some(email_id) = submission_id.strip_prefix(SUBMISSION_ID_PREFIX) else {
            continue;
        };
        email_by_reference.insert(format!("#{}", creation_id), email_id.to_string());
        email_by_reference.insert(submission_id.to_string(), email_id.to_string());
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
    for (key, value) in patch {
        let Some(key) = crate::jmap::methods::email::normalize_patch_key(key) else {
            continue;
        };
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
    leaves_drafts && enters_sent
}

pub async fn set(
    ctx: &Arc<JmapContext>,
    args: Value,
    created_ids_out: &mut HashMap<String, String>,
) -> Result<Value, MethodError> {
    set_if(ctx, args, created_ids_out, None, &|_| true).await
}

pub(crate) async fn set_if(
    ctx: &Arc<JmapContext>,
    args: Value,
    created_ids_out: &mut HashMap<String, String>,
    send_id: Option<&str>,
    may_send: &(dyn Fn(&crate::db::CachedMessage) -> bool + Send + Sync),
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

    let mut created = serde_json::Map::new();
    let mut not_created = serde_json::Map::new();

    let old_state = ctx.db.jmap_state_get("EmailSubmission").unwrap_or(0);
    let access_token = ctx.session.read().await.access_token.clone();

    for (creation_id, sub) in creates {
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
            not_created.insert(
                creation_id.clone(),
                json!({"type": "forbiddenToSend", "description": "It changed before it was sent."}),
            );
            continue;
        }

        let expected_primary = format!("identity-{}", account_id);
        let requested_identity_id = sub
            .get("identityId")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string());

        let resolved_sender: Option<(String, Option<String>, Option<String>)> = {
            let s = ctx.session.read().await;
            match requested_identity_id.as_deref() {
                None | Some("") => Some((s.email.clone(), None, None)),
                Some(id) if id == expected_primary => Some((s.email.clone(), None, None)),
                Some(id) => s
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
            }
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
                    not_created.insert(
                        creation_id,
                        json!({"type": "forbiddenToSend", "description": e.to_string()}),
                    );
                    continue;
                }
                (b, unsealed)
            }
            Err(description) => {
                not_created.insert(
                    creation_id,
                    json!({"type": "forbiddenToSend", "description": description}),
                );
                continue;
            }
        };

        let (body, unsealed) = body;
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
                    Ok(()) => ctx.client.send_mail(&access_token, &again).await,
                    Err(sealing_error) => Err(sealing_error),
                };
            }
        }
        match outcome {
            Ok(_) => {
                let sub_id = format!("{}{}", SUBMISSION_ID_PREFIX, resolved_id);
                created.insert(
                    creation_id.clone(),
                    json!({
                        "id": sub_id.clone(),
                        "sendAt": chrono::Utc::now().to_rfc3339(),
                        "undoStatus": "final",
                        "deliveryStatus": null,
                    }),
                );
                created_ids_out.insert(creation_id, sub_id);
                let _ = ctx.db.jmap_state_bump("EmailSubmission");
            }
            Err(e) => {
                let mut problem = json!({"type": "forbiddenToSend", "description": e.to_string()});
                if send_id.is_some() && crate::smtp::server::is_transient_send_error(&e) {
                    problem["mayHaveBeenSent"] = json!(true);
                }
                not_created.insert(creation_id, problem);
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
        "notUpdated": null,
        "destroyed": [],
        "notDestroyed": null,
    }))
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
            .upsert_cached_message(id, "drafts", Some("Subj"), Some("a@b.com"), Some("to@x.com, two@y.com"), Some("2026-01-01T00:00:00Z"), 10, Some("body"), Some("{}"))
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
    async fn get_always_not_found() {
        let (ctx, _a, _d) = test_ctx();
        let res = ok(get(&ctx, json!({"ids": ["s1", "s2"]})).await);
        assert!(res["list"].as_array().unwrap().is_empty());
        assert_eq!(res["notFound"], json!(["s1", "s2"]));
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
            .upsert_cached_message("e0", "drafts", Some("S"), Some("a@b.com"), None, Some("2026-01-01T00:00:00Z"), 1, Some("b"), Some("{}"))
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
