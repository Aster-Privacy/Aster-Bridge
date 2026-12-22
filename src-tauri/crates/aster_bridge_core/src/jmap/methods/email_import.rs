//
// Aster Communications Inc.
//
// Copyright (c) 2026 Aster Communications Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later
//
use std::collections::HashMap;
use std::sync::Arc;

use chrono::{DateTime, SecondsFormat, Utc};
use serde_json::{json, Map, Value};

use crate::imap::append::{append_imported_message, AppendFlags, AppendOutcome};
use crate::jmap::dispatcher::MethodError;
use crate::jmap::state::{JmapContext, StateChange};
use crate::jmap::store;

const MAX_IMPORTS: usize = super::MAX_OBJECTS_IN_SET;
const MAX_IMPORT_BYTES: i64 = 50_000_000;
const MAX_KEYWORD_CHARS: usize = 255;
const FLAG_SEEN: i64 = 1;
const FLAG_ANSWERED: i64 = 2;
const FLAG_FLAGGED: i64 = 4;
const FLAG_DRAFT: i64 = 16;

struct Imported {
    id: String,
    thread_id: String,
    size: i64,
}

struct Request {
    blob_id: String,
    folder: String,
    flags: AppendFlags,
    keywords_given: bool,
    received_at: Option<DateTime<Utc>>,
}

fn invalid(property: &str, description: &str) -> Value {
    json!({
        "type": "invalidProperties",
        "properties": [property],
        "description": description,
    })
}

fn valid_keyword(keyword: &str) -> bool {
    !keyword.is_empty()
        && keyword.len() <= MAX_KEYWORD_CHARS
        && keyword
            .bytes()
            .all(|b| (0x21..=0x7e).contains(&b) && !matches!(b, b'(' | b')' | b'{' | b']' | b'%' | b'*' | b'"' | b'\\'))
}

fn flags_from_keywords(keywords: Option<&Value>) -> Result<AppendFlags, Value> {
    let mut flags = AppendFlags::default();
    let keywords = match keywords {
        None | Some(Value::Null) => return Ok(flags),
        Some(Value::Object(map)) => map,
        Some(_) => return Err(invalid("keywords", "keywords must be an object")),
    };
    for (keyword, value) in keywords {
        if !valid_keyword(keyword) {
            return Err(invalid("keywords", "a keyword is not valid"));
        }
        if value != &Value::Bool(true) {
            return Err(invalid("keywords", "a keyword's value must be true"));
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

fn flag_bits(flags: &AppendFlags) -> i64 {
    let mut bits = 0;
    if flags.seen {
        bits |= FLAG_SEEN;
    }
    if flags.answered {
        bits |= FLAG_ANSWERED;
    }
    if flags.flagged {
        bits |= FLAG_FLAGGED;
    }
    if flags.draft {
        bits |= FLAG_DRAFT;
    }
    bits
}

fn parse_received_at(value: Option<&Value>) -> Result<Option<DateTime<Utc>>, Value> {
    let not_a_date = || invalid("receivedAt", "receivedAt must be a UTC date such as 2026-01-02T03:04:05Z");
    match value {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) if s.ends_with('Z') => DateTime::parse_from_rfc3339(s)
            .map(|d| Some(d.with_timezone(&Utc)))
            .map_err(|_| not_a_date()),
        Some(_) => Err(not_a_date()),
    }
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
    let keywords_given = !matches!(spec.get("keywords"), None | Some(Value::Null));
    let received_at = parse_received_at(spec.get("receivedAt"))?;

    Ok(Request {
        blob_id,
        folder,
        flags,
        keywords_given,
        received_at,
    })
}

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

fn apply_draft_metadata(ctx: &Arc<JmapContext>, id: &str, request: &Request) {
    if request.keywords_given {
        let current = ctx
            .db
            .get_cached_message(id)
            .ok()
            .flatten()
            .map(|m| m.flags)
            .unwrap_or(0);
        let keyword_mask = FLAG_SEEN | FLAG_ANSWERED | FLAG_FLAGGED;
        let flags = (current & !keyword_mask) | flag_bits(&request.flags) | FLAG_DRAFT;
        if let Err(e) = ctx.db.set_message_flags_by_id(id, flags) {
            tracing::warn!("imported draft keywords were not stored: {}", e);
        }
    }
    if let Some(received_at) = request.received_at {
        if let Err(e) = ctx.db.set_message_date(id, &received_at.to_rfc3339_opts(SecondsFormat::AutoSi, true)) {
            tracing::warn!("imported draft date was not stored: {}", e);
        }
    }
}

async fn import_one(
    ctx: &Arc<JmapContext>,
    label_by_id: &HashMap<String, String>,
    spec: &Value,
) -> Result<Imported, Value> {
    let request = parse_request(spec, label_by_id)?;

    match ctx.db.jmap_blob_size(&request.blob_id) {
        Ok(Some(size)) if size > MAX_IMPORT_BYTES => {
            return Err(json!({
                "type": "tooLarge",
                "maxSize": MAX_IMPORT_BYTES,
                "description": "the message is too large to import",
            }))
        }
        Ok(Some(_)) => {}
        Ok(None) => {
            return Err(json!({
                "type": "blobNotFound",
                "notFound": [request.blob_id],
            }))
        }
        Err(e) => return Err(json!({"type": "serverFail", "description": e})),
    }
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
        let (_, id) = crate::imap::server::append_draft(&ctx.db, &ctx.client, &ctx.session, &data)
            .await
            .map_err(|e| set_error(&e))?;
        apply_draft_metadata(ctx, &id, &request);
        id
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
        test_ctx_with(crate::api_client::ApiClient::new(), None)
    }

    fn test_ctx_with(
        client: crate::api_client::ApiClient,
        identity_key: Option<&str>,
    ) -> (Arc<JmapContext>, tempfile::TempDir) {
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
            identity_key: identity_key.map(String::from),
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
        let client = Arc::new(client);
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
        let flags = flags_from_keywords(Some(&json!({"$Seen": true, "$flagged": true}))).unwrap();
        assert!(flags.seen && flags.flagged);
        assert!(!flags.draft && !flags.answered);
        let all = flags_from_keywords(Some(&json!({"$SEEN": true, "$answered": true, "$Draft": true, "$flagged": true}))).unwrap();
        assert!(all.seen && all.answered && all.draft && all.flagged);
        assert_eq!(flag_bits(&all), FLAG_SEEN | FLAG_ANSWERED | FLAG_FLAGGED | FLAG_DRAFT);
        assert_eq!(flags_from_keywords(None).unwrap(), AppendFlags::default());
        assert_eq!(flags_from_keywords(Some(&Value::Null)).unwrap(), AppendFlags::default());
        assert_eq!(flags_from_keywords(Some(&json!({}))).unwrap(), AppendFlags::default());
    }

    #[test]
    fn keywords_must_be_true() {
        for value in [json!(false), json!(null), json!("true"), json!(1), json!({})] {
            let err = flags_from_keywords(Some(&json!({"$draft": value}))).unwrap_err();
            assert_eq!(err["properties"], json!(["keywords"]), "{}", value);
        }
        assert!(flags_from_keywords(Some(&json!(["$seen"]))).is_err());
    }

    #[test]
    fn keyword_syntax_is_checked() {
        let too_long = format!("${}", "a".repeat(MAX_KEYWORD_CHARS));
        for keyword in ["", "a b", "$se(en", "$se)en", "{x", "x]", "50%", "a*", "a\"b", "a\\b", "caf\u{e9}", "a\u{7f}", "\t", "a\r\nb", too_long.as_str()] {
            assert!(!valid_keyword(keyword), "{:?}", keyword);
            let err = flags_from_keywords(Some(&json!({ keyword: true }))).unwrap_err();
            assert_eq!(err["description"], json!("a keyword is not valid"), "{:?}", keyword);
        }
        for keyword in ["$seen", "work", "x[1", "a}b", "~!#&'+,-./:;<=>?@^_`|"] {
            assert!(valid_keyword(keyword), "{:?}", keyword);
        }
        assert!(valid_keyword(&"a".repeat(MAX_KEYWORD_CHARS)));
    }

    #[test]
    fn other_keywords_are_refused_rather_than_dropped() {
        for keyword in ["$forwarded", "$junk", "$notjunk", "$phishing", "work", "$deleted"] {
            let err = flags_from_keywords(Some(&json!({ keyword: true }))).unwrap_err();
            assert_eq!(err["properties"], json!(["keywords"]), "{}", keyword);
        }
    }

    #[test]
    fn received_at_must_be_a_utc_date() {
        let parsed = parse_received_at(Some(&json!("2024-07-12T13:04:05Z"))).unwrap().unwrap();
        assert_eq!(parsed.to_rfc3339(), "2024-07-12T13:04:05+00:00");
        assert!(parse_received_at(Some(&json!("2024-07-12T13:04:05.250Z"))).unwrap().is_some());
        assert!(parse_received_at(None).unwrap().is_none());
        assert!(parse_received_at(Some(&Value::Null)).unwrap().is_none());
        for bad in [
            json!("2024-07-12T13:04:05+02:00"),
            json!("2024-07-12T13:04:05-00:00"),
            json!("2024-07-12T13:04:05"),
            json!("2024-07-12T13:04:05z"),
            json!("2024-07-12"),
            json!("Z"),
            json!("yesterday"),
            json!(1720789445),
            json!({}),
        ] {
            let err = parse_received_at(Some(&bad)).unwrap_err();
            assert_eq!(err["properties"], json!(["receivedAt"]), "{}", bad);
        }
    }

    #[tokio::test]
    async fn an_oversized_blob_is_too_large() {
        let (ctx, _d) = test_ctx();
        put_blob(&ctx, "blob-big", MESSAGE);
        ctx.db
            .with_conn(|conn| {
                conn.execute(
                    "UPDATE jmap_blob SET size = ?1 WHERE blob_id = 'blob-big'",
                    [MAX_IMPORT_BYTES + 1],
                )?;
                Ok(())
            })
            .unwrap();
        let res = run(
            &ctx,
            json!({"emails": {"b": {"blobId": "blob-big", "mailboxIds": {"mbx_inbox": true}}}}),
        )
        .await;
        assert_eq!(res["notCreated"]["b"]["type"], json!("tooLarge"));
        assert_eq!(res["notCreated"]["b"]["maxSize"], json!(MAX_IMPORT_BYTES));
        assert_eq!(ctx.db.jmap_blob_size("blob-big").unwrap(), Some(MAX_IMPORT_BYTES + 1));
        assert_eq!(ctx.db.jmap_blob_size("blob-none").unwrap(), None);
    }

    async fn spawn_drafts_backend() -> (String, Arc<tokio::sync::Mutex<usize>>) {
        use axum::{routing::post, Json, Router};
        let count = Arc::new(tokio::sync::Mutex::new(0usize));
        let seen = count.clone();
        let app = Router::new().route(
            "/mail/v1/drafts",
            post(move || {
                let seen = seen.clone();
                async move {
                    let mut n = seen.lock().await;
                    *n += 1;
                    Json(json!({"id": format!("draft-{}", *n), "version": 1, "success": true}))
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        (base, count)
    }

    #[tokio::test]
    async fn a_draft_import_keeps_its_keywords_and_received_at() {
        let (base, calls) = spawn_drafts_backend().await;
        let (ctx, _d) = test_ctx_with(
            crate::api_client::ApiClient::new_with_base_url(&base),
            Some("identity-key-for-import"),
        );
        put_blob(&ctx, "blob-d", MESSAGE);
        let old_state = ctx.db.jmap_state_get("Email").unwrap();
        let res = run(
            &ctx,
            json!({"emails": {
                "flagged": {
                    "blobId": "blob-d",
                    "mailboxIds": {"mbx_drafts": true},
                    "keywords": {"$draft": true, "$flagged": true},
                    "receivedAt": "2024-07-12T13:04:05Z",
                },
                "plain": {"blobId": "blob-d", "mailboxIds": {"mbx_drafts": true}},
            }}),
        )
        .await;
        assert_eq!(res["notCreated"], Value::Null, "{}", res);
        assert_eq!(*calls.lock().await, 2);

        let flagged_id = res["created"]["flagged"]["id"].as_str().unwrap().to_string();
        let flagged = ctx.db.get_cached_message(&flagged_id).unwrap().unwrap();
        assert_eq!(flagged.folder, "drafts");
        assert_eq!(flagged.flags & (FLAG_SEEN | FLAG_ANSWERED | FLAG_FLAGGED | FLAG_DRAFT), FLAG_FLAGGED | FLAG_DRAFT);
        let date = DateTime::parse_from_rfc3339(flagged.date.as_deref().unwrap()).unwrap();
        assert_eq!(date.with_timezone(&Utc).to_rfc3339(), "2024-07-12T13:04:05+00:00");

        let plain_id = res["created"]["plain"]["id"].as_str().unwrap().to_string();
        assert_ne!(plain_id, flagged_id);
        let plain = ctx.db.get_cached_message(&plain_id).unwrap().unwrap();
        assert_eq!(plain.flags & FLAG_DRAFT, FLAG_DRAFT);
        assert_ne!(plain.date.as_deref(), flagged.date.as_deref());

        assert!(ctx.db.jmap_state_get("Email").unwrap() > old_state);
        assert_ne!(res["newState"], res["oldState"]);
    }

    #[tokio::test]
    async fn a_sent_message_imported_to_the_inbox_is_listed() {
        use crate::imap::server::tests::{spawn_mock_backend_full, MockOpts};
        let (base, _calls) = spawn_mock_backend_full(MockOpts::default()).await;
        let (ctx, _d) = test_ctx_with(
            crate::api_client::ApiClient::new_with_base_url(&base),
            Some("identity-key-for-import"),
        );
        ctx.db
            .upsert_cached_message(
                "sent-src",
                "sent",
                Some("Project question"),
                Some("tester@aster.test"),
                Some("bob@example.com"),
                Some("2026-05-21T10:00:00+00:00"),
                0,
                Some("hi"),
                None,
            )
            .unwrap();
        put_blob(
            &ctx,
            "blob-s",
            b"From: tester@aster.test\r\nTo: bob@example.com\r\nSubject: Project question\r\nDate: Thu, 21 May 2026 10:00:00 +0000\r\nMessage-ID: <own-1@aster.test>\r\n\r\nhi\r\n",
        );
        let res = run(
            &ctx,
            json!({"emails": {"s": {"blobId": "blob-s", "mailboxIds": {"mbx_inbox": true}}}}),
        )
        .await;
        let id = res["created"]["s"]["id"].as_str().unwrap_or_else(|| panic!("{}", res)).to_string();
        let stored = ctx.db.get_cached_message(&id).unwrap().expect("the import is not listed");
        assert_eq!(stored.folder, "inbox");
        assert!(ctx.db.get_cached_message("sent-src").unwrap().is_some());
    }

    #[tokio::test]
    async fn a_draft_import_without_the_draft_keyword_is_still_a_draft() {
        let (base, _calls) = spawn_drafts_backend().await;
        let (ctx, _d) = test_ctx_with(
            crate::api_client::ApiClient::new_with_base_url(&base),
            Some("identity-key-for-import"),
        );
        put_blob(&ctx, "blob-d", MESSAGE);
        let res = run(
            &ctx,
            json!({"emails": {"d": {"blobId": "blob-d", "mailboxIds": {"mbx_drafts": true}, "keywords": {"$answered": true}}}}),
        )
        .await;
        let id = res["created"]["d"]["id"].as_str().unwrap().to_string();
        let stored = ctx.db.get_cached_message(&id).unwrap().unwrap();
        assert_eq!(stored.flags & (FLAG_SEEN | FLAG_ANSWERED | FLAG_FLAGGED | FLAG_DRAFT), FLAG_ANSWERED | FLAG_DRAFT);
    }

    #[tokio::test]
    async fn a_draft_import_with_bad_keywords_sends_nothing() {
        let (base, calls) = spawn_drafts_backend().await;
        let (ctx, _d) = test_ctx_with(
            crate::api_client::ApiClient::new_with_base_url(&base),
            Some("identity-key-for-import"),
        );
        put_blob(&ctx, "blob-d", MESSAGE);
        let res = run(
            &ctx,
            json!({"emails": {
                "a": {"blobId": "blob-d", "mailboxIds": {"mbx_drafts": true}, "keywords": {"$draft": false}},
                "b": {"blobId": "blob-d", "mailboxIds": {"mbx_drafts": true}, "receivedAt": "2024-07-12T13:04:05+01:00"},
            }}),
        )
        .await;
        assert_eq!(res["notCreated"]["a"]["properties"], json!(["keywords"]));
        assert_eq!(res["notCreated"]["b"]["properties"], json!(["receivedAt"]));
        assert_eq!(*calls.lock().await, 0);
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
        let account = ctx.account_id().await;
        let body = json!({
            "using": ["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:mail"],
            "methodCalls": [["Email/import", {"accountId": account, "emails": {"d": {"blobId": "blob-nope", "mailboxIds": {"mbx_drafts": true}}}}, "i"]],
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
            .upsert_cached_message("e9", "inbox", Some("S"), Some("tester@aster.test"), Some("to@x.com"), Some("2026-01-01T00:00:00Z"), 4, Some("body"), Some("{}"))
            .unwrap();
        let body = json!({
            "using": ["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:mail", "urn:ietf:params:jmap:submission"],
            "methodCalls": [["EmailSubmission/set", {
                "accountId": account,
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
