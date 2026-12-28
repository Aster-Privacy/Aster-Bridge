//
// Aster Communications Inc.
//
// Copyright (c) 2026 Aster Communications Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later
//
use std::sync::Arc;

use serde_json::{json, Value};

use crate::jmap::dispatcher::MethodError;
use crate::jmap::methods::mailbox::partition_ops;
use crate::jmap::state::JmapContext;

pub async fn get(ctx: &Arc<JmapContext>, args: Value) -> Result<Value, MethodError> {
    let account_id = ctx.require_account(&args).await?;
    let want: Vec<String> = args
        .get("ids")
        .and_then(|v| v.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|v| v.as_str().map(|s| s.to_string()))
                .collect()
        })
        .unwrap_or_default();
    if want.len() > super::MAX_OBJECTS_IN_GET {
        return Err(MethodError::new("requestTooLarge", "too many ids"));
    }

    let mut list = Vec::new();
    let mut not_found = Vec::new();

    for tid in &want {
        let email_ids = ctx
            .db
            .with_conn(|conn| {
                let mut stmt = conn.prepare(
                    "SELECT aster_id FROM message_cache \
                     WHERE thread_id = ?1 OR (thread_id IS NULL AND aster_id = ?1) \
                     ORDER BY julianday(date) ASC",
                )?;
                let rows = stmt.query_map([tid], |r| r.get::<_, String>(0))?;
                rows.collect::<std::result::Result<Vec<String>, _>>()
            })
            .unwrap_or_default();
        if email_ids.is_empty() {
            not_found.push(tid.clone());
        } else {
            list.push(json!({"id": tid, "emailIds": email_ids}));
        }
    }

    let state = ctx.db.jmap_state_get("Thread").unwrap_or(0);
    Ok(json!({
        "accountId": account_id,
        "state": state.to_string(),
        "list": list,
        "notFound": not_found,
    }))
}

pub async fn changes(ctx: &Arc<JmapContext>, args: Value) -> Result<Value, MethodError> {
    let account_id = ctx.require_account(&args).await?;
    let since = args
        .get("sinceState")
        .and_then(|v| v.as_str())
        .and_then(|s| s.parse::<i64>().ok())
        .ok_or_else(|| MethodError::invalid_args("sinceState required"))?;
    let max_changes = crate::jmap::methods::max_changes_arg(&args)?;
    let (entries, _partial_state, too_old, has_more) = ctx
        .db
        .jmap_changes_since_limited("Thread", since, max_changes)
        .map_err(|e| MethodError::new("serverError", e))?;
    if too_old {
        return Err(MethodError::new(
            "cannotCalculateChanges",
            "sinceState too old",
        ));
    }
    let new_state = if has_more { _partial_state } else { ctx.db.jmap_state_get("Thread").unwrap_or(since) };
    let (created, updated, destroyed) = partition_ops(entries);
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::session::Session;
    use crate::db::Database;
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

    fn test_ctx() -> (Arc<JmapContext>, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let db = Arc::new(Database::open_with_key(dir.path(), &[4u8; 32]).unwrap());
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

    fn add_msg(ctx: &Arc<JmapContext>, id: &str, thread: Option<&str>, date: &str) {
        ctx.db
            .upsert_cached_message(id, "inbox", Some("s"), Some("a@b.com"), Some("c@d.com"), Some(date), 10, Some("body"), Some("{}"))
            .unwrap();
        ctx.db.update_message_thread_and_msgid(id, thread, None).unwrap();
    }

    #[tokio::test]
    async fn get_groups_messages_in_thread_ordered_by_date() {
        let (ctx, _d) = test_ctx();
        add_msg(&ctx, "m1", Some("t1"), "2026-01-02T00:00:00Z");
        add_msg(&ctx, "m2", Some("t1"), "2026-01-01T00:00:00Z");
        let res = ok(get(&ctx, json!({"ids": ["t1"]})).await);
        assert_eq!(res["list"][0]["id"], json!("t1"));
        assert_eq!(res["list"][0]["emailIds"], json!(["m2", "m1"]));
    }

    #[tokio::test]
    async fn get_orders_thread_members_by_instant_across_offsets() {
        let (ctx, _d) = test_ctx();
        add_msg(&ctx, "later", Some("t2"), "2026-01-02T09:30:00Z");
        add_msg(&ctx, "earlier", Some("t2"), "2026-01-02T11:00:00+02:00");
        let res = ok(get(&ctx, json!({"ids": ["t2"]})).await);
        assert_eq!(res["list"][0]["emailIds"], json!(["earlier", "later"]));
    }

    #[tokio::test]
    async fn get_singleton_thread_via_aster_id() {
        let (ctx, _d) = test_ctx();
        add_msg(&ctx, "solo", None, "2026-01-01T00:00:00Z");
        let res = ok(get(&ctx, json!({"ids": ["solo"]})).await);
        assert_eq!(res["list"][0]["emailIds"], json!(["solo"]));
    }

    fn add_headed(ctx: &Arc<JmapContext>, id: &str, date: &str, headers: Value) {
        ctx.db
            .upsert_cached_message(id, "inbox", Some("s"), Some("a@b.com"), Some("c@d.com"), Some(date), 10, Some("body"), Some(&headers.to_string()))
            .unwrap();
    }

    fn thread_of(ctx: &Arc<JmapContext>, id: &str) -> String {
        ctx.db.get_cached_message(id).unwrap().unwrap().thread_id.unwrap_or_else(|| id.to_string())
    }

    async fn github_pair(first_is_original: bool) -> (Arc<JmapContext>, tempfile::TempDir) {
        let (ctx, d) = test_ctx();
        let original = json!({"message_id": "<org/repo/pull/7@github.com>"});
        let reply = json!({
            "message_id": "<org/repo/pull/7/c1@github.com>",
            "in_reply_to": "<org/repo/pull/7@github.com>",
            "references": "<org/repo/pull/7@github.com>",
        });
        if first_is_original {
            add_headed(&ctx, "orig", "2026-01-01T00:00:00Z", original);
            add_headed(&ctx, "reply", "2026-01-02T00:00:00Z", reply);
        } else {
            add_headed(&ctx, "reply", "2026-01-02T00:00:00Z", reply);
            add_headed(&ctx, "orig", "2026-01-01T00:00:00Z", original);
        }
        (ctx, d)
    }

    #[tokio::test]
    async fn get_returns_both_messages_of_a_references_chain_in_either_arrival_order() {
        for first_is_original in [true, false] {
            let (ctx, _d) = github_pair(first_is_original).await;
            let tid = thread_of(&ctx, "orig");
            assert_eq!(tid, thread_of(&ctx, "reply"), "original first: {}", first_is_original);
            let res = ok(get(&ctx, json!({"ids": [tid.clone()]})).await);
            assert_eq!(res["list"][0]["id"], json!(tid));
            assert_eq!(res["list"][0]["emailIds"], json!(["orig", "reply"]));
        }
    }

    #[tokio::test]
    async fn a_client_listing_mail_then_loading_threads_sees_one_conversation() {
        let (ctx, _d) = github_pair(false).await;
        add_headed(&ctx, "other", "2026-01-03T00:00:00Z", json!({"message_id": "<unrelated@x.test>"}));
        let account = ctx.account_id().await;
        let call = |calls: Value| {
            let ctx = ctx.clone();
            async move {
                let body = json!({"using": ["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:mail"], "methodCalls": calls});
                crate::jmap::dispatcher::dispatch_request(&ctx, body).await.ok().expect("dispatch")
            }
        };
        let resp = call(json!([
            ["Email/query", {"accountId": account, "collapseThreads": true, "sort": [{"property": "receivedAt", "isAscending": false}]}, "q"],
            ["Email/get", {"accountId": account, "#ids": {"resultOf": "q", "name": "Email/query", "path": "/ids"}, "properties": ["threadId"]}, "e"],
        ]))
        .await;
        let emails = resp["methodResponses"][1][1]["list"].as_array().unwrap().clone();
        let thread_of_email = |id: &str| emails.iter().find(|e| e["id"] == json!(id)).unwrap()["threadId"].clone();
        assert_eq!(thread_of_email("orig"), thread_of_email("reply"));
        assert_ne!(thread_of_email("orig"), thread_of_email("other"));

        let mut ids: Vec<Value> = emails.iter().map(|e| e["threadId"].clone()).collect();
        ids.sort_by_key(|v| v.to_string());
        ids.dedup();
        let resp = call(json!([["Thread/get", {"accountId": account, "ids": ids}, "t"]])).await;
        let threads = resp["methodResponses"][0][1]["list"].as_array().unwrap();
        assert_eq!(threads.len(), 2, "two conversations, not three: {:?}", threads);
        let shared = threads.iter().find(|t| t["id"] == thread_of_email("orig")).unwrap();
        assert_eq!(shared["emailIds"], json!(["orig", "reply"]));
    }

    #[tokio::test]
    async fn a_message_without_thread_headers_keeps_its_own_thread() {
        let (ctx, _d) = test_ctx();
        add_headed(&ctx, "bare", "2026-01-01T00:00:00Z", json!({"is_html": false}));
        add_headed(&ctx, "other", "2026-01-02T00:00:00Z", json!({"message_id": "<o@x.test>"}));
        assert_eq!(thread_of(&ctx, "bare"), "bare");
        let res = ok(get(&ctx, json!({"ids": ["bare"]})).await);
        assert_eq!(res["list"][0]["emailIds"], json!(["bare"]));
        assert_ne!(thread_of(&ctx, "other"), thread_of(&ctx, "bare"));
    }

    #[tokio::test]
    async fn a_known_thread_id_is_never_rewritten_by_a_later_message() {
        let (ctx, _d) = test_ctx();
        add_headed(&ctx, "a", "2026-01-01T00:00:00Z", json!({"message_id": "<a@x.test>"}));
        add_headed(&ctx, "b", "2026-01-02T00:00:00Z", json!({"message_id": "<b@x.test>"}));
        let (ta, tb) = (thread_of(&ctx, "a"), thread_of(&ctx, "b"));
        assert_ne!(ta, tb);
        add_headed(
            &ctx,
            "link",
            "2026-01-03T00:00:00Z",
            json!({"message_id": "<l@x.test>", "references": "<a@x.test> <b@x.test>"}),
        );
        assert_eq!(thread_of(&ctx, "a"), ta);
        assert_eq!(thread_of(&ctx, "b"), tb);
        assert_eq!(thread_of(&ctx, "link"), ta, "the linking message joins the first referenced chain");
    }

    #[tokio::test]
    async fn changes_report_a_new_conversation_then_its_reply_then_its_removal() {
        let (ctx, _d) = test_ctx();
        let start = ctx.db.jmap_state_get("Thread").unwrap();
        add_headed(&ctx, "orig", "2026-01-01T00:00:00Z", json!({"message_id": "<o@x.test>"}));
        let res = ok(changes(&ctx, json!({"sinceState": start.to_string()})).await);
        assert_eq!(res["created"], json!(["orig"]));
        let after_orig = res["newState"].clone();

        add_headed(&ctx, "reply", "2026-01-02T00:00:00Z", json!({"message_id": "<r@x.test>", "in_reply_to": "<o@x.test>"}));
        let res = ok(changes(&ctx, json!({"sinceState": after_orig})).await);
        assert_eq!(res["created"], json!([]));
        assert_eq!(res["updated"], json!(["orig"]));
        let after_reply = res["newState"].clone();

        ctx.db.delete_message_by_aster_id("reply").unwrap();
        ctx.db.delete_message_by_aster_id("orig").unwrap();
        let res = ok(changes(&ctx, json!({"sinceState": after_reply})).await);
        assert_eq!(res["destroyed"], json!(["orig"]));
        let res = ok(get(&ctx, json!({"ids": ["orig"]})).await);
        assert_eq!(res["notFound"], json!(["orig"]));
    }

    #[tokio::test]
    async fn get_unknown_thread_is_not_found() {
        let (ctx, _d) = test_ctx();
        let res = ok(get(&ctx, json!({"ids": ["nope"]})).await);
        assert!(res["list"].as_array().unwrap().is_empty());
        assert_eq!(res["notFound"], json!(["nope"]));
    }

    #[tokio::test]
    async fn get_empty_ids() {
        let (ctx, _d) = test_ctx();
        let res = ok(get(&ctx, json!({})).await);
        assert!(res["list"].as_array().unwrap().is_empty());
        assert!(res["notFound"].as_array().unwrap().is_empty());
    }

    #[tokio::test]
    async fn get_rejects_too_many_ids() {
        let (ctx, _d) = test_ctx();
        let ids: Vec<String> = (0..501).map(|i| i.to_string()).collect();
        assert_eq!(err_kind(get(&ctx, json!({"ids": ids})).await), "requestTooLarge");
    }

    #[tokio::test]
    async fn changes_requires_since_state() {
        let (ctx, _d) = test_ctx();
        assert_eq!(err_kind(changes(&ctx, json!({})).await), "invalidArguments");
    }

    #[tokio::test]
    async fn changes_partitions_ops() {
        let (ctx, _d) = test_ctx();
        ctx.db.jmap_change_log_append("Thread", 1, "t1", "created").unwrap();
        let res = ok(changes(&ctx, json!({"sinceState": "0"})).await);
        assert_eq!(res["created"], json!(["t1"]));
        assert_eq!(res["oldState"], json!("0"));
    }

    #[tokio::test]
    async fn changes_honours_max_changes_and_continues_from_the_new_state() {
        let (ctx, _d) = test_ctx();
        ctx.db.jmap_record_sync_batch("Thread", &["t1"]).unwrap();
        ctx.db.jmap_record_sync_batch("Thread", &["t2"]).unwrap();
        let first = ok(changes(&ctx, json!({"sinceState": "0", "maxChanges": 1})).await);
        assert_eq!(first["created"], json!(["t1"]));
        assert_eq!(first["hasMoreChanges"], json!(true));
        assert_eq!(first["newState"], json!("1"));
        let rest = ok(changes(&ctx, json!({"sinceState": "1", "maxChanges": 1})).await);
        assert_eq!(rest["created"], json!(["t2"]));
        assert_eq!(rest["hasMoreChanges"], json!(false));
        assert_eq!(rest["newState"], json!("2"));
    }

    #[tokio::test]
    async fn changes_reject_a_max_changes_that_is_not_positive() {
        let (ctx, _d) = test_ctx();
        for bad in [json!(0), json!(-1), json!("5"), json!(1.5)] {
            assert_eq!(
                err_kind(changes(&ctx, json!({"sinceState": "0", "maxChanges": bad})).await),
                "invalidArguments"
            );
        }
    }

    #[tokio::test]
    async fn changes_too_old_rejected() {
        let (ctx, _d) = test_ctx();
        ctx.db.jmap_change_log_append("Thread", 50, "t1", "created").unwrap();
        assert_eq!(
            err_kind(changes(&ctx, json!({"sinceState": "1"})).await),
            "cannotCalculateChanges"
        );
    }
}
