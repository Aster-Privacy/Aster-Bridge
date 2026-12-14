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

/// The email a submission is for: its `emailId`, or the email a creation id of this
/// request stands for.
fn email_id_of(sub: &Value, created_ids: &HashMap<String, String>) -> Option<String> {
    let raw = sub
        .get("emailId")
        .and_then(|v| v.as_str())
        .or_else(|| {
            sub.get("#emailId")
                .and_then(|v| v.get("resultOf"))
                .and_then(|v| v.as_str())
        })?;
    Some(
        created_ids
            .get(raw.trim_start_matches('#'))
            .cloned()
            .unwrap_or_else(|| raw.to_string()),
    )
}

struct Envelope {
    mail_from: Option<String>,
    rcpt_to: Vec<String>,
}

/// A submission's `envelope` (RFC 8621 7): who the message goes to, whatever its headers
/// say. Absent, the message's own recipients are used.
fn parse_envelope(sub: &Value) -> Result<Option<Envelope>, Value> {
    let invalid = |description: &str| {
        json!({
            "type": "invalidProperties",
            "properties": ["envelope"],
            "description": description,
        })
    };
    let envelope = match sub.get("envelope") {
        None | Some(Value::Null) => return Ok(None),
        Some(Value::Object(map)) => map,
        Some(_) => return Err(invalid("envelope must be an object")),
    };
    let mail_from = envelope
        .get("mailFrom")
        .and_then(|v| v.get("email"))
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let mut rcpt_to: Vec<String> = Vec::new();
    for entry in envelope
        .get("rcptTo")
        .and_then(|v| v.as_array())
        .ok_or_else(|| invalid("rcptTo must list the recipients"))?
    {
        let address = entry
            .get("email")
            .and_then(|v| v.as_str())
            .map(|s| strip_header_chars(s.trim()))
            .filter(|s| !s.is_empty() && s.contains('@'))
            .ok_or_else(|| invalid("every rcptTo needs an email address"))?;
        if !rcpt_to.iter().any(|seen| seen.eq_ignore_ascii_case(&address)) {
            rcpt_to.push(address);
        }
    }
    if rcpt_to.is_empty() {
        return Err(invalid("rcptTo must list at least one recipient"));
    }
    Ok(Some(Envelope { mail_from, rcpt_to }))
}

/// The address in a recipient that may be written `Name <address>`.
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

/// Makes a message go to exactly the envelope's recipients. Those in its To and Cc headers
/// stay there, those in its Bcc stay Bcc, and a recipient the headers do not name (as a
/// Bcc is not, in a message built to be sent) goes as Bcc. A header recipient the envelope
/// leaves out is dropped.
fn apply_envelope(body: &mut Value, rcpt_to: &[String]) {
    let wanted = |address: &str| {
        rcpt_to
            .iter()
            .any(|r| r.eq_ignore_ascii_case(bare_address(address)))
    };
    let to: Vec<String> = string_list(body, "to").into_iter().filter(|a| wanted(a)).collect();
    let cc: Vec<String> = string_list(body, "cc").into_iter().filter(|a| wanted(a)).collect();
    let mut bcc: Vec<String> = string_list(body, "bcc").into_iter().filter(|a| wanted(a)).collect();
    for address in rcpt_to {
        let named = |list: &[String]| {
            list.iter()
                .any(|a| bare_address(a).eq_ignore_ascii_case(address))
        };
        if !named(&to) && !named(&cc) && !named(&bcc) {
            bcc.push(address.clone());
        }
    }
    body["to"] = json!(to);
    set_list(body, "cc", cc);
    set_list(body, "bcc", bcc);
}

/// Whether an `Email/set` patch takes the email out of `drafts_id`.
fn leaves_drafts(patch: &Value, drafts_id: Option<&str>) -> bool {
    let (Some(patch), Some(drafts_id)) = (patch.as_object(), drafts_id) else {
        return false;
    };
    let pointer = format!("mailboxIds/{}", drafts_id);
    if let Some(value) = patch.get(&pointer).or_else(|| patch.get(&format!("/{}", pointer))) {
        return matches!(value, Value::Null | Value::Bool(false));
    }
    patch
        .get("mailboxIds")
        .and_then(|v| v.as_object())
        .map(|m| m.get(drafts_id).and_then(|v| v.as_bool()) != Some(true))
        .unwrap_or(false)
}

/// What `onSuccessUpdateEmail` and `onSuccessDestroyEmail` ask for once a submission was
/// made: the `Email/set` the server answers with (RFC 8621 7.5), after the submission's
/// own response. A draft taken out of Drafts is deleted: the send already filed a copy in
/// Sent, which is the copy a client moves it to.
pub async fn on_success_email_set(
    ctx: &Arc<JmapContext>,
    args: &Value,
    result: &Value,
    created_ids: &HashMap<String, String>,
) -> Option<Value> {
    let update_on_success = args.get("onSuccessUpdateEmail").and_then(|v| v.as_object());
    let destroy_on_success = args.get("onSuccessDestroyEmail").and_then(|v| v.as_array());
    if update_on_success.is_none() && destroy_on_success.is_none() {
        return None;
    }
    let created = result.get("created").and_then(|v| v.as_object())?;
    let creates = args.get("create").and_then(|v| v.as_object())?;
    let account_id = result.get("accountId").cloned().unwrap_or(Value::Null);
    let drafts_id = crate::jmap::store::label_to_mailbox_id_map(&ctx.db).get("drafts").cloned();

    let mut update = serde_json::Map::new();
    let mut destroy: Vec<Value> = Vec::new();
    for creation_id in created.keys() {
        let Some(email_id) = creates
            .get(creation_id)
            .and_then(|sub| email_id_of(sub, created_ids))
        else {
            continue;
        };
        let reference = format!("#{}", creation_id);
        let destroyed = destroy_on_success
            .map(|list| list.iter().any(|v| v.as_str() == Some(reference.as_str())))
            .unwrap_or(false);
        let patch = update_on_success.and_then(|m| m.get(&reference));
        let was_draft = ctx
            .db
            .get_cached_message(&email_id)
            .ok()
            .flatten()
            .map(|m| m.folder == "drafts")
            .unwrap_or(false);
        if destroyed || (was_draft && patch.is_some_and(|p| leaves_drafts(p, drafts_id.as_deref()))) {
            destroy.push(json!(email_id));
        } else if let Some(patch) = patch {
            update.insert(email_id, patch.clone());
        }
    }
    if update.is_empty() && destroy.is_empty() {
        return None;
    }

    let request = json!({"accountId": account_id, "update": update, "destroy": destroy});
    match crate::jmap::methods::email::set(ctx, request, &mut HashMap::new()).await {
        Ok(done) => Some(done),
        Err(e) => Some(json!({"type": e.kind, "description": e.message})),
    }
}

pub async fn set(
    ctx: &Arc<JmapContext>,
    args: Value,
    created_ids_out: &mut HashMap<String, String>,
) -> Result<Value, MethodError> {
    let account_id = ctx.require_account(&args).await?;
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
        let Some(resolved_id) = email_id_of(&sub, created_ids_out) else {
            not_created.insert(
                creation_id.clone(),
                json!({"type": "invalidProperties", "properties": ["emailId"]}),
            );
            continue;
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

        // Resolve identityId to a cached send identity. The default
        // "identity-{account}" form (and an absent identityId) maps to primary.
        // Non-primary ids resolve to an enabled alias / custom-domain identity.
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
        if let Some(from) = envelope.as_ref().and_then(|e| e.mail_from.as_deref()) {
            if !from.eq_ignore_ascii_case(&sender_email) {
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
                    apply_envelope(&mut b, &envelope.rcpt_to);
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
                let sub_id = format!("submission-{}", resolved_id);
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
                not_created.insert(
                    creation_id,
                    json!({"type": "forbiddenToSend", "description": e.to_string()}),
                );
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
    #[test]
    fn envelope_recipients_replace_the_headers_recipients() {
        let mut body = json!({"to": ["a@x.com", "gone@x.com"], "cc": ["c@x.com"]});
        apply_envelope(
            &mut body,
            &["A@X.com".to_string(), "c@x.com".to_string(), "secret@y.com".to_string()],
        );
        assert_eq!(body["to"], json!(["a@x.com"]));
        assert_eq!(body["cc"], json!(["c@x.com"]));
        assert_eq!(body["bcc"], json!(["secret@y.com"]));
    }

    #[test]
    fn envelope_keeps_a_bcc_from_the_message_and_does_not_repeat_it() {
        let mut body = json!({"to": ["a@x.com"], "bcc": ["Hidden <h@x.com>"]});
        apply_envelope(&mut body, &["a@x.com".to_string(), "h@x.com".to_string()]);
        assert_eq!(body["to"], json!(["a@x.com"]));
        assert_eq!(body["bcc"], json!(["Hidden <h@x.com>"]));
        assert!(body.get("cc").is_none());
    }

    #[test]
    fn parse_envelope_reads_sender_and_recipients() {
        let sub = json!({"envelope": {
            "mailFrom": {"email": " me@x.com "},
            "rcptTo": [{"email": "a@x.com"}, {"email": "A@x.com"}, {"email": "b@y.com"}]
        }});
        let envelope = parse_envelope(&sub).unwrap().unwrap();
        assert_eq!(envelope.mail_from.as_deref(), Some("me@x.com"));
        assert_eq!(envelope.rcpt_to, vec!["a@x.com", "b@y.com"]);
        assert!(parse_envelope(&json!({})).unwrap().is_none());
    }

    #[test]
    fn parse_envelope_refuses_no_recipients_and_bad_addresses() {
        for envelope in [
            json!({"mailFrom": {"email": "me@x.com"}}),
            json!({"rcptTo": []}),
            json!({"rcptTo": [{"email": "nobody"}]}),
            json!({"rcptTo": [{}]}),
        ] {
            let err = parse_envelope(&json!({"envelope": envelope})).err().unwrap();
            assert_eq!(err["properties"], json!(["envelope"]));
        }
        assert!(parse_envelope(&json!({"envelope": "x"})).is_err());
    }

    #[tokio::test]
    async fn set_refuses_a_mail_from_that_is_not_the_identity() {
        let (ctx, account, _d) = test_ctx();
        add_msg(&ctx, "e3");
        let args = json!({"create": {"c1": {
            "emailId": "e3",
            "identityId": format!("identity-{}", account),
            "envelope": {"mailFrom": {"email": "someone@else.com"}, "rcptTo": [{"email": "to@x.com"}]},
        }}});
        let res = ok(set(&ctx, args, &mut HashMap::new()).await);
        assert_eq!(res["notCreated"]["c1"]["type"], json!("forbiddenMailFrom"));
    }

    #[tokio::test]
    async fn set_resolves_an_email_made_earlier_in_the_request() {
        let (ctx, account, _d) = test_ctx();
        add_msg(&ctx, "e4");
        let mut made = HashMap::new();
        made.insert("m".to_string(), "e4".to_string());
        let args = json!({"create": {"c1": {"emailId": "#m", "identityId": format!("identity-{}", account)}}});
        let res = ok(set(&ctx, args, &mut made).await);
        // Found: it got as far as sending, which the stub account cannot do.
        assert_eq!(res["notCreated"]["c1"]["type"], json!("forbiddenToSend"));
    }

    #[test]
    fn leaves_drafts_reads_both_patch_forms() {
        let drafts = Some("mbx_drafts");
        assert!(leaves_drafts(&json!({"mailboxIds/mbx_drafts": null, "mailboxIds/mbx_sent": true}), drafts));
        assert!(leaves_drafts(&json!({"mailboxIds": {"mbx_sent": true}}), drafts));
        assert!(!leaves_drafts(&json!({"mailboxIds": {"mbx_drafts": true}}), drafts));
        assert!(!leaves_drafts(&json!({"keywords/$draft": null}), drafts));
        assert!(!leaves_drafts(&json!({"mailboxIds/mbx_drafts": null}), None));
    }

    #[tokio::test]
    async fn no_follow_up_without_on_success_arguments() {
        let (ctx, _a, _d) = test_ctx();
        let args = json!({"create": {"c1": {"emailId": "e1"}}});
        let result = json!({"accountId": "a", "created": {"c1": {"id": "submission-e1"}}});
        assert!(on_success_email_set(&ctx, &args, &result, &HashMap::new()).await.is_none());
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
        assert!(on_success_email_set(&ctx, &args, &result, &HashMap::new()).await.is_none());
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
        let done = on_success_email_set(&ctx, &args, &result, &HashMap::new()).await.unwrap();
        // The patch reached Email/set; the stub account cannot reach the server to apply it.
        assert_eq!(done["notUpdated"]["e6"]["type"], json!("serverFail"));
        assert_eq!(done["destroyed"], json!([]));
    }
}
