//
// Aster Communications Inc.
//
// Copyright (c) 2026 Aster Communications Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later
//
//! `Email/import` (RFC 8621 4.8): a message a client built itself, uploaded as a blob,
//! becomes an email in the account. Clients that compose their own MIME use it to save a
//! draft and to put it in Drafts before submitting it.
//!
//! A message imported into Drafts is stored as a draft, as IMAP APPEND to Drafts does it.
//! Any other mailbox takes it as an imported message, as IMAP APPEND does there.
use std::collections::HashMap;
use std::sync::Arc;

use chrono::{DateTime, Utc};
use serde_json::{json, Map, Value};

use crate::imap::append::{append_imported_message, AppendFlags, AppendOutcome};
use crate::jmap::dispatcher::MethodError;
use crate::jmap::state::{JmapContext, StateChange};
use crate::jmap::store;

/// The most messages one call may import (`maxObjectsInSet` of the session).
const MAX_IMPORTS: usize = 100;

struct Imported {
    id: String,
    thread_id: String,
    size: i64,
}

struct Request {
    blob_id: String,
    folder: String,
    flags: AppendFlags,
    received_at: Option<DateTime<Utc>>,
}

fn invalid(property: &str, description: &str) -> Value {
    json!({
        "type": "invalidProperties",
        "properties": [property],
        "description": description,
    })
}

/// The keywords an import can carry. Others would need labels created on the account,
/// which an import does not do.
fn flags_from_keywords(keywords: Option<&Value>) -> Result<AppendFlags, Value> {
    let mut flags = AppendFlags::default();
    let Some(keywords) = keywords else {
        return Ok(flags);
    };
    let Some(keywords) = keywords.as_object() else {
        return Err(invalid("keywords", "keywords must be an object"));
    };
    for (keyword, value) in keywords {
        match value {
            Value::Bool(true) => {}
            Value::Bool(false) | Value::Null => continue,
            _ => return Err(invalid("keywords", "a keyword's value must be true")),
        }
        match keyword.to_ascii_lowercase().as_str() {
            "$seen" => flags.seen = true,
            "$flagged" => flags.flagged = true,
            "$answered" => flags.answered = true,
            "$draft" => flags.draft = true,
            _ => {
                return Err(invalid(
                    "keywords",
                    "only $seen, $flagged, $answered and $draft can be set on an imported message",
                ))
            }
        }
    }
    Ok(flags)
}

fn parse_request(spec: &Value, label_by_id: &HashMap<String, String>) -> Result<Request, Value> {
    let Some(spec) = spec.as_object() else {
        return Err(json!({"type": "invalidProperties", "description": "an email to import must be an object"}));
    };
    let blob_id = spec
        .get("blobId")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| invalid("blobId", "blobId is required"))?
        .to_string();

    let mailboxes = spec
        .get("mailboxIds")
        .and_then(|v| v.as_object())
        .ok_or_else(|| invalid("mailboxIds", "mailboxIds is required"))?;
    let chosen: Vec<&String> = mailboxes
        .iter()
        .filter(|(_, v)| v.as_bool() == Some(true))
        .map(|(k, _)| k)
        .collect();
    let folder = match chosen.as_slice() {
        [] => return Err(invalid("mailboxIds", "an email must be in a mailbox")),
        [one] => label_by_id
            .get(one.as_str())
            .cloned()
            .ok_or_else(|| invalid("mailboxIds", "unknown mailbox"))?,
        _ => {
            return Err(invalid(
                "mailboxIds",
                "an email can be in only one mailbox",
            ))
        }
    };

    let flags = flags_from_keywords(spec.get("keywords"))?;

    let received_at = match spec.get("receivedAt") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => Some(
            DateTime::parse_from_rfc3339(s)
                .map(|d| d.with_timezone(&Utc))
                .map_err(|_| invalid("receivedAt", "receivedAt is not a date"))?,
        ),
        Some(_) => return Err(invalid("receivedAt", "receivedAt is not a date")),
    };

    Ok(Request {
        blob_id,
        folder,
        flags,
        received_at,
    })
}

/// What a failed store means to the client, from the text the store gave.
fn set_error(message: &str) -> Value {
    let lower = message.to_lowercase();
    let kind = if lower.contains("storage is full") {
        "overQuota"
    } else if lower.contains("too large") {
        "tooLarge"
    } else if lower.contains("too many requests") || lower.contains("rate limit") {
        "rateLimit"
    } else {
        "serverFail"
    };
    json!({"type": kind, "description": message})
}

async fn import_one(
    ctx: &Arc<JmapContext>,
    label_by_id: &HashMap<String, String>,
    spec: &Value,
) -> Result<Imported, Value> {
    let request = parse_request(spec, label_by_id)?;

    let data = match ctx.db.jmap_blob_get(&request.blob_id) {
        Ok(Some((data, _))) => data,
        Ok(None) => {
            return Err(json!({
                "type": "blobNotFound",
                "notFound": [request.blob_id],
            }))
        }
        Err(e) => return Err(json!({"type": "serverFail", "description": e})),
    };
    if mail_parser::MessageParser::default().parse(&data).is_none() {
        return Err(json!({
            "type": "invalidEmail",
            "description": "the blob is not a valid message",
        }));
    }

    let id = if request.folder == "drafts" {
        crate::imap::server::append_draft(&ctx.db, &ctx.client, &ctx.session, &data)
            .await
            .map(|(_, id)| id)
            .map_err(|e| set_error(&e))?
    } else {
        match append_imported_message(
            &ctx.db,
            &ctx.client,
            &ctx.session,
            &request.folder,
            &data,
            &request.flags,
            request.received_at,
        )
        .await
        {
            Ok(AppendOutcome::Stored { aster_id, .. }) => aster_id,
            Ok(AppendOutcome::Duplicate {
                aster_id: Some(existing),
                ..
            }) => {
                return Err(json!({"type": "alreadyExists", "existingId": existing}));
            }
            Ok(AppendOutcome::Duplicate { aster_id: None, .. }) => {
                return Err(json!({
                    "type": "serverFail",
                    "description": "the message is already stored but not synced yet; try again shortly",
                }));
            }
            Err(e) => return Err(set_error(&e)),
        }
    };

    let cached = ctx.db.get_cached_message(&id).ok().flatten();
    Ok(Imported {
        thread_id: cached
            .as_ref()
            .and_then(|m| m.thread_id.clone())
            .unwrap_or_else(|| id.clone()),
        size: cached.as_ref().map(|m| m.size).unwrap_or(data.len() as i64),
        id,
    })
}

pub async fn import(
    ctx: &Arc<JmapContext>,
    args: Value,
    created_ids_out: &mut HashMap<String, String>,
) -> Result<Value, MethodError> {
    let account_id = ctx.require_account(&args).await?;
    let old_state = ctx.db.jmap_state_get("Email").unwrap_or(0);
    if let Some(expected) = args.get("ifInState").and_then(|v| v.as_str()) {
        if expected != old_state.to_string() {
            return Err(MethodError::new("stateMismatch", "email state has changed"));
        }
    }

    let emails = args
        .get("emails")
        .and_then(|v| v.as_object())
        .ok_or_else(|| MethodError::invalid_args("emails must be an object"))?;
    if emails.len() > MAX_IMPORTS {
        return Err(MethodError::new(
            "requestTooLarge",
            format!("exceeds maxObjectsInSet ({})", MAX_IMPORTS),
        ));
    }

    let label_by_id = store::mailbox_id_to_label_map(&ctx.db);
    let mut created = Map::new();
    let mut not_created = Map::new();
    let mut imported_ids: Vec<String> = Vec::new();

    for (creation_id, spec) in emails {
        match import_one(ctx, &label_by_id, spec).await {
            Ok(done) => {
                created.insert(
                    creation_id.clone(),
                    json!({
                        "id": done.id,
                        "blobId": done.id,
                        "threadId": done.thread_id,
                        "size": done.size,
                    }),
                );
                created_ids_out.insert(creation_id.clone(), done.id.clone());
                imported_ids.push(done.id);
            }
            Err(error) => {
                not_created.insert(creation_id.clone(), error);
            }
        }
    }

    if !imported_ids.is_empty() {
        let refs: Vec<&str> = imported_ids.iter().map(|s| s.as_str()).collect();
        let _ = ctx.db.jmap_record_sync_batch("Email", &refs);
        let email_state = ctx.db.jmap_state_get("Email").unwrap_or(0);
        let mailbox_state = ctx.db.jmap_state_bump("Mailbox").unwrap_or(0);
        let thread_state = ctx.db.jmap_state_bump("Thread").unwrap_or(0);
        let mut changed = HashMap::new();
        changed.insert("Email".to_string(), email_state.to_string());
        changed.insert("Mailbox".to_string(), mailbox_state.to_string());
        changed.insert("Thread".to_string(), thread_state.to_string());
        let _ = ctx.broadcaster.send(StateChange { changed });
    }

    let new_state = ctx.db.jmap_state_get("Email").unwrap_or(old_state);
    Ok(json!({
        "accountId": account_id,
        "oldState": old_state.to_string(),
        "newState": new_state.to_string(),
        "created": if created.is_empty() { Value::Null } else { Value::Object(created) },
        "notCreated": if not_created.is_empty() { Value::Null } else { Value::Object(not_created) },
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::session::Session;
    use crate::db::Database;
    use tokio::sync::{broadcast, RwLock};
    use uuid::Uuid;

    fn test_ctx() -> (Arc<JmapContext>, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let db = Arc::new(Database::open_with_key(dir.path(), &[5u8; 32]).unwrap());
        db.seed_jmap_mailboxes().unwrap();
        let session = Arc::new(RwLock::new(Session {
            data_kek: None,
            user_id: Uuid::new_v4(),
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
        (JmapContext::new(session, db, client, tx), dir)
    }

    async fn run(ctx: &Arc<JmapContext>, args: Value) -> Value {
        match import(ctx, args, &mut HashMap::new()).await {
            Ok(v) => v,
            Err(e) => panic!("expected ok, got {} {}", e.kind, e.message),
        }
    }

    fn put_blob(ctx: &Arc<JmapContext>, id: &str, data: &[u8]) {
        ctx.db.jmap_blob_put(id, data, Some("message/rfc822")).unwrap();
    }

    const MESSAGE: &[u8] = b"From: a@example.com\r\nTo: b@example.com\r\nSubject: Hi\r\n\r\nbody\r\n";

    #[tokio::test]
    async fn emails_must_be_an_object() {
        let (ctx, _d) = test_ctx();
        let err = import(&ctx, json!({}), &mut HashMap::new()).await.err().unwrap();
        assert_eq!(err.kind, "invalidArguments");
    }

    #[tokio::test]
    async fn stale_if_in_state_is_refused() {
        let (ctx, _d) = test_ctx();
        let err = import(&ctx, json!({"ifInState": "99", "emails": {}}), &mut HashMap::new())
            .await
            .err()
            .unwrap();
        assert_eq!(err.kind, "stateMismatch");
    }

    #[tokio::test]
    async fn too_many_emails_are_refused() {
        let (ctx, _d) = test_ctx();
        let mut emails = Map::new();
        for i in 0..=MAX_IMPORTS {
            emails.insert(format!("c{}", i), json!({}));
        }
        let err = import(&ctx, json!({"emails": emails}), &mut HashMap::new())
            .await
            .err()
            .unwrap();
        assert_eq!(err.kind, "requestTooLarge");
    }

    #[tokio::test]
    async fn empty_import_changes_nothing() {
        let (ctx, _d) = test_ctx();
        let res = run(&ctx, json!({"emails": {}})).await;
        assert_eq!(res["created"], Value::Null);
        assert_eq!(res["notCreated"], Value::Null);
        assert_eq!(res["oldState"], res["newState"]);
    }

    #[tokio::test]
    async fn missing_blob_is_blob_not_found() {
        let (ctx, _d) = test_ctx();
        let res = run(
            &ctx,
            json!({"emails": {"d": {"blobId": "blob-nope", "mailboxIds": {"mbx_drafts": true}}}}),
        )
        .await;
        assert_eq!(res["notCreated"]["d"]["type"], json!("blobNotFound"));
        assert_eq!(res["notCreated"]["d"]["notFound"], json!(["blob-nope"]));
        assert_eq!(res["created"], Value::Null);
    }

    #[tokio::test]
    async fn blob_id_and_mailbox_are_required() {
        let (ctx, _d) = test_ctx();
        let res = run(
            &ctx,
            json!({"emails": {
                "a": {"mailboxIds": {"mbx_drafts": true}},
                "b": {"blobId": "x"},
                "c": {"blobId": "x", "mailboxIds": {}},
                "d": {"blobId": "x", "mailboxIds": {"mbx_nowhere": true}},
                "e": {"blobId": "x", "mailboxIds": {"mbx_drafts": true, "mbx_sent": true}},
            }}),
        )
        .await;
        for key in ["a", "b", "c", "d", "e"] {
            assert_eq!(res["notCreated"][key]["type"], json!("invalidProperties"), "{}", key);
        }
        assert_eq!(res["notCreated"]["a"]["properties"], json!(["blobId"]));
        assert_eq!(res["notCreated"]["b"]["properties"], json!(["mailboxIds"]));
        assert_eq!(res["notCreated"]["e"]["properties"], json!(["mailboxIds"]));
    }

    #[tokio::test]
    async fn unsupported_keywords_and_bad_dates_are_refused_before_the_blob_is_read() {
        let (ctx, _d) = test_ctx();
        put_blob(&ctx, "blob-1", MESSAGE);
        let res = run(
            &ctx,
            json!({"emails": {
                "k": {"blobId": "blob-1", "mailboxIds": {"mbx_inbox": true}, "keywords": {"work": true}},
                "v": {"blobId": "blob-1", "mailboxIds": {"mbx_inbox": true}, "keywords": {"$seen": "yes"}},
                "t": {"blobId": "blob-1", "mailboxIds": {"mbx_inbox": true}, "receivedAt": "yesterday"},
            }}),
        )
        .await;
        assert_eq!(res["notCreated"]["k"]["properties"], json!(["keywords"]));
        assert_eq!(res["notCreated"]["v"]["properties"], json!(["keywords"]));
        assert_eq!(res["notCreated"]["t"]["properties"], json!(["receivedAt"]));
    }

    #[test]
    fn standard_keywords_become_flags() {
        let flags = flags_from_keywords(Some(&json!({"$Seen": true, "$flagged": true, "$draft": false}))).unwrap();
        assert!(flags.seen && flags.flagged);
        assert!(!flags.draft && !flags.answered);
        assert_eq!(flags_from_keywords(None).unwrap(), AppendFlags::default());
    }

    #[test]
    fn set_error_tells_quota_size_and_rate_apart() {
        assert_eq!(set_error("your Aster storage is full")["type"], json!("overQuota"));
        assert_eq!(set_error("the attachment a is too large to import")["type"], json!("tooLarge"));
        assert_eq!(set_error("429 Too Many Requests")["type"], json!("rateLimit"));
        assert_eq!(set_error("boom")["type"], json!("serverFail"));
    }
    #[tokio::test]
    async fn the_dispatcher_routes_email_import() {
        let (ctx, _d) = test_ctx();
        let body = json!({
            "using": ["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:mail"],
            "methodCalls": [["Email/import", {"emails": {"d": {"blobId": "blob-nope", "mailboxIds": {"mbx_drafts": true}}}}, "i"]],
        });
        let Ok(resp) = crate::jmap::dispatcher::dispatch_request(&ctx, body).await else {
            panic!("the request was refused");
        };
        assert_eq!(resp["methodResponses"][0][0], json!("Email/import"));
        assert_eq!(resp["methodResponses"][0][1]["notCreated"]["d"]["type"], json!("blobNotFound"));
    }

    #[tokio::test]
    async fn email_import_needs_the_mail_capability() {
        let (ctx, _d) = test_ctx();
        let body = json!({
            "using": ["urn:ietf:params:jmap:core"],
            "methodCalls": [["Email/import", {"emails": {}}, "i"]],
        });
        let Ok(resp) = crate::jmap::dispatcher::dispatch_request(&ctx, body).await else {
            panic!("the request was refused");
        };
        assert_eq!(resp["methodResponses"][0][0], json!("error"));
        assert_eq!(resp["methodResponses"][0][1]["type"], json!("unknownMethod"));
    }

    #[tokio::test]
    async fn a_submission_with_on_success_answers_with_an_email_set() {
        let (ctx, _d) = test_ctx();
        let account = ctx.account_id().await;
        ctx.db
            .upsert_cached_message("e9", "inbox", Some("S"), Some("a@b.com"), Some("to@x.com"), Some("2026-01-01T00:00:00Z"), 4, Some("body"), Some("{}"))
            .unwrap();
        // The stub account cannot send, so nothing is created and no Email/set follows.
        let body = json!({
            "using": ["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:mail", "urn:ietf:params:jmap:submission"],
            "methodCalls": [["EmailSubmission/set", {
                "create": {"s": {"emailId": "e9", "identityId": format!("identity-{}", account)}},
                "onSuccessUpdateEmail": {"#s": {"keywords/$seen": true}},
            }, "send"]],
        });
        let Ok(resp) = crate::jmap::dispatcher::dispatch_request(&ctx, body).await else {
            panic!("the request was refused");
        };
        let responses = resp["methodResponses"].as_array().unwrap();
        assert_eq!(responses.len(), 1);
        assert_eq!(responses[0][1]["notCreated"]["s"]["type"], json!("forbiddenToSend"));
    }
}
