//
// Aster Communications Inc.
//
// Copyright (c) 2026 Aster Communications Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later
//
use std::sync::Arc;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use serde_json::{json, Value};

use crate::auth::session::{SendIdentity, SendIdentityKind};
use crate::jmap::dispatcher::MethodError;
use crate::jmap::state::JmapContext;

// Stable, derivable JMAP identity id. Primary keeps the historical
// "identity-{account}" form so existing clients are unaffected; non-primary
// identities encode their address so submission.rs can resolve them back
// without extra state.
pub fn identity_id(account_id: &str, identity: &SendIdentity) -> String {
    match identity.kind {
        SendIdentityKind::Primary => format!("identity-{}", account_id),
        _ => format!(
            "identity-{}-{}",
            account_id,
            URL_SAFE_NO_PAD.encode(identity.address.as_bytes())
        ),
    }
}

fn identity_json(account_id: &str, identity: &SendIdentity) -> Value {
    let name = identity.display_name.clone().unwrap_or_else(|| {
        identity
            .address
            .split('@')
            .next()
            .unwrap_or(&identity.address)
            .to_string()
    });
    json!({
        "id": identity_id(account_id, identity),
        "name": name,
        "email": identity.address,
        "replyTo": null,
        "bcc": null,
        "textSignature": "",
        "htmlSignature": "",
        "mayDelete": false
    })
}

const IDENTITY_PROPERTIES: &[&str] = &[
    "id",
    "name",
    "email",
    "replyTo",
    "bcc",
    "textSignature",
    "htmlSignature",
    "mayDelete",
];

pub async fn get(ctx: &Arc<JmapContext>, args: Value) -> Result<Value, MethodError> {
    let account_id = ctx.require_account(&args).await?;
    let properties = crate::jmap::methods::submission::requested_properties(&args, IDENTITY_PROPERTIES)?;
    let all: Vec<Value> = {
        let s = ctx.session.read().await;
        if s.send_identities.is_empty() {
            // No cached identities (e.g. vault not decryptable): fall back to a
            // single primary identity derived from the session email.
            let email = s.email.clone();
            let name = email.split('@').next().unwrap_or(&email).to_string();
            vec![json!({
                "id": format!("identity-{}", account_id),
                "name": name,
                "email": email,
                "replyTo": null,
                "bcc": null,
                "textSignature": "",
                "htmlSignature": "",
                "mayDelete": false
            })]
        } else {
            s.send_identities
                .iter()
                .filter(|i| i.enabled)
                .map(|i| identity_json(&account_id, i))
                .collect()
        }
    };
    let mut list: Vec<Value> = Vec::new();
    let mut not_found: Vec<String> = Vec::new();
    match args.get("ids") {
        None | Some(Value::Null) => list = all,
        Some(Value::Array(ids)) => {
            if ids.len() > 500 {
                return Err(MethodError::new("requestTooLarge", "too many ids"));
            }
            for id in ids {
                let id = id
                    .as_str()
                    .ok_or_else(|| MethodError::invalid_args("ids must be a list of strings"))?;
                match all.iter().find(|identity| identity["id"] == id) {
                    Some(identity) => list.push(identity.clone()),
                    None => not_found.push(id.to_string()),
                }
            }
        }
        Some(_) => return Err(MethodError::invalid_args("ids must be a list of strings")),
    }
    let state = ctx.db.jmap_state_get("Identity").unwrap_or(0);
    Ok(json!({
        "accountId": account_id,
        "state": state.to_string(),
        "list": list
            .into_iter()
            .map(|v| crate::jmap::methods::submission::project(v, &properties))
            .collect::<Vec<_>>(),
        "notFound": not_found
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
    let (entries, partial_state, too_old, has_more) = ctx
        .db
        .jmap_changes_since_limited("Identity", since, max_changes)
        .map_err(|e| MethodError::new("serverError", e))?;
    let current = ctx.db.jmap_state_get("Identity").unwrap_or(0);
    if too_old || (since != current && entries.is_empty()) {
        return Err(MethodError::new("cannotCalculateChanges", "sinceState is not known"));
    }
    let new_state = if has_more { partial_state } else { current };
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

pub async fn set(ctx: &Arc<JmapContext>, args: Value) -> Result<Value, MethodError> {
    let account_id = ctx.require_account(&args).await?;
    let state = ctx.db.jmap_state_get("Identity").unwrap_or(0).to_string();
    if let Some(expected) = args.get("ifInState").and_then(|v| v.as_str()) {
        if expected != state {
            return Err(MethodError::new("stateMismatch", "identity state has changed"));
        }
    }
    let known: Vec<String> = {
        let get = get(ctx, json!({"accountId": account_id, "properties": ["id"]})).await?;
        get["list"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|v| v["id"].as_str().map(String::from))
            .collect()
    };
    let forbidden = |description: &str| json!({"type": "forbidden", "description": description});
    let mut not_created = serde_json::Map::new();
    for creation_id in args.get("create").and_then(|v| v.as_object()).into_iter().flat_map(|m| m.keys()) {
        not_created.insert(
            creation_id.clone(),
            forbidden("identities are managed in the account and cannot be created here"),
        );
    }
    let mut not_updated = serde_json::Map::new();
    for id in args.get("update").and_then(|v| v.as_object()).into_iter().flat_map(|m| m.keys()) {
        let error = if known.contains(id) {
            forbidden("identities are managed in the account and cannot be changed here")
        } else {
            json!({"type": "notFound"})
        };
        not_updated.insert(id.clone(), error);
    }
    let mut not_destroyed = serde_json::Map::new();
    for id in args.get("destroy").and_then(|v| v.as_array()).into_iter().flatten().filter_map(|v| v.as_str()) {
        let error = if known.iter().any(|k| k == id) {
            forbidden("identities cannot be deleted here")
        } else {
            json!({"type": "notFound"})
        };
        not_destroyed.insert(id.to_string(), error);
    }
    let or_null = |map: serde_json::Map<String, Value>| {
        if map.is_empty() { Value::Null } else { Value::Object(map) }
    };
    Ok(json!({
        "accountId": account_id,
        "oldState": state,
        "newState": state,
        "created": null,
        "notCreated": or_null(not_created),
        "updated": null,
        "notUpdated": or_null(not_updated),
        "destroyed": null,
        "notDestroyed": or_null(not_destroyed),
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

    fn test_ctx(email: &str) -> (Arc<JmapContext>, String, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let db = Arc::new(Database::open_with_key(dir.path(), &[6u8; 32]).unwrap());
        db.seed_jmap_mailboxes().unwrap();
        let account = Uuid::new_v4();
        let session = Arc::new(RwLock::new(Session {
            data_kek: None,
            user_id: account,
            username: "tester".to_string(),
            email: email.to_string(),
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

    #[tokio::test]
    async fn get_builds_identity_from_email() {
        let (ctx, account, _d) = test_ctx("alice@aster.test");
        let res = ok(get(&ctx, json!({})).await);
        let id = &res["list"][0];
        assert_eq!(id["email"], json!("alice@aster.test"));
        assert_eq!(id["name"], json!("alice"));
        assert_eq!(id["id"], json!(format!("identity-{}", account)));
        assert_eq!(id["mayDelete"], json!(false));
        assert_eq!(res["notFound"], json!([]));
    }

    #[tokio::test]
    async fn get_name_falls_back_to_full_when_no_at() {
        let (ctx, _account, _d) = test_ctx("plainuser");
        let res = ok(get(&ctx, json!({})).await);
        assert_eq!(res["list"][0]["name"], json!("plainuser"));
    }

    #[tokio::test]
    async fn get_rejects_wrong_account() {
        let (ctx, _account, _d) = test_ctx("alice@aster.test");
        assert_eq!(
            err_kind(get(&ctx, json!({"accountId": "wrong"})).await),
            "accountNotFound"
        );
    }

    #[tokio::test]
    async fn get_signatures_empty() {
        let (ctx, _account, _d) = test_ctx("alice@aster.test");
        let res = ok(get(&ctx, json!({})).await);
        assert_eq!(res["list"][0]["textSignature"], json!(""));
        assert_eq!(res["list"][0]["htmlSignature"], json!(""));
    }

    #[test]
    fn primary_identity_id_is_stable_form() {
        let id = SendIdentity {
            address: "alice@aster.test".to_string(),
            auth_hash_b64: None,
            display_name: None,
            kind: SendIdentityKind::Primary,
            enabled: true,
            sending_disabled: false,
            sender_id: "primary".to_string(),
        };
        assert_eq!(identity_id("acct", &id), "identity-acct");
    }

    #[test]
    fn non_primary_identity_id_encodes_address_and_is_unique() {
        let alias = SendIdentity {
            address: "sales@example.com".to_string(),
            auth_hash_b64: Some("h".to_string()),
            display_name: None,
            kind: SendIdentityKind::Alias,
            enabled: true,
            sending_disabled: false,
            sender_id: "alias-1".to_string(),
        };
        let other = SendIdentity {
            address: "support@example.com".to_string(),
            auth_hash_b64: Some("h".to_string()),
            display_name: None,
            kind: SendIdentityKind::CustomDomain,
            enabled: true,
            sending_disabled: false,
            sender_id: "domain-1".to_string(),
        };
        let a = identity_id("acct", &alias);
        let b = identity_id("acct", &other);
        assert!(a.starts_with("identity-acct-"));
        assert_ne!(a, b);
        assert_ne!(a, "identity-acct");
    }

    #[tokio::test]
    async fn get_lists_one_identity_per_enabled_send_identity() {
        let (ctx, account, _d) = test_ctx("alice@aster.test");
        {
            let mut s = ctx.session.write().await;
            s.send_identities = vec![
                SendIdentity {
                    address: "alice@aster.test".to_string(),
                    auth_hash_b64: None,
                    display_name: None,
                    kind: SendIdentityKind::Primary,
                    enabled: true,
                    sending_disabled: false,
                    sender_id: "primary".to_string(),
                },
                SendIdentity {
                    address: "sales@example.com".to_string(),
                    auth_hash_b64: Some("hash".to_string()),
                    display_name: Some("Sales".to_string()),
                    kind: SendIdentityKind::CustomDomain,
                    enabled: true,
                    sending_disabled: false,
                    sender_id: "domain-2".to_string(),
                },
                SendIdentity {
                    address: "off@example.com".to_string(),
                    auth_hash_b64: Some("hash2".to_string()),
                    display_name: None,
                    kind: SendIdentityKind::Alias,
                    enabled: false,
                    sending_disabled: false,
                    sender_id: "alias-2".to_string(),
                },
            ];
        }
        let res = ok(get(&ctx, json!({})).await);
        let list = res["list"].as_array().unwrap();
        // primary + sales (disabled one filtered out)
        assert_eq!(list.len(), 2);
        assert_eq!(list[0]["id"], json!(format!("identity-{}", account)));
        assert_eq!(list[1]["email"], json!("sales@example.com"));
        assert_eq!(list[1]["name"], json!("Sales"));
    }

    #[tokio::test]
    async fn get_honours_ids_and_properties() {
        let (ctx, account, _d) = test_ctx("alice@aster.test");
        let mine = format!("identity-{}", account);
        let res = ok(get(&ctx, json!({"ids": [mine, "identity-ghost"], "properties": ["email"]})).await);
        assert_eq!(res["list"], json!([{"id": mine, "email": "alice@aster.test"}]));
        assert_eq!(res["notFound"], json!(["identity-ghost"]));
        assert_eq!(
            err_kind(get(&ctx, json!({"properties": ["nope"]})).await),
            "invalidArguments"
        );
        assert_eq!(err_kind(get(&ctx, json!({"ids": "x"})).await), "invalidArguments");
    }

    #[tokio::test]
    async fn changes_is_empty_at_the_current_state_and_refuses_others() {
        let (ctx, _account, _d) = test_ctx("alice@aster.test");
        let res = ok(changes(&ctx, json!({"sinceState": "0"})).await);
        assert_eq!(res["created"], json!([]));
        assert_eq!(res["newState"], json!("0"));
        assert_eq!(
            err_kind(changes(&ctx, json!({"sinceState": "5"})).await),
            "cannotCalculateChanges"
        );
        assert_eq!(err_kind(changes(&ctx, json!({})).await), "invalidArguments");
    }

    #[tokio::test]
    async fn changes_reject_a_max_changes_that_is_not_positive() {
        let (ctx, _a, _d) = test_ctx("user@example.test");
        for bad in [json!(0), json!(-1), json!("5"), json!(1.5)] {
            assert_eq!(
                err_kind(changes(&ctx, json!({"sinceState": "0", "maxChanges": bad})).await),
                "invalidArguments"
            );
        }
    }

    #[tokio::test]
    async fn set_forbids_every_change_and_reports_unknown_ids() {
        let (ctx, account, _d) = test_ctx("alice@aster.test");
        let mine = format!("identity-{}", account);
        let args = json!({
            "create": {"n": {"name": "New", "email": "new@aster.test"}},
            "update": {mine.clone(): {"name": "Renamed"}, "ghost": {"name": "x"}},
            "destroy": [mine.clone(), "ghost"],
        });
        let res = ok(set(&ctx, args).await);
        assert_eq!(res["notCreated"]["n"]["type"], json!("forbidden"));
        assert_eq!(res["notUpdated"][&mine]["type"], json!("forbidden"));
        assert_eq!(res["notUpdated"]["ghost"]["type"], json!("notFound"));
        assert_eq!(res["notDestroyed"][&mine]["type"], json!("forbidden"));
        assert_eq!(res["notDestroyed"]["ghost"]["type"], json!("notFound"));
        assert_eq!(res["oldState"], res["newState"]);
        assert_eq!(res["created"], Value::Null);
    }

    #[tokio::test]
    async fn set_checks_if_in_state() {
        let (ctx, _account, _d) = test_ctx("alice@aster.test");
        assert_eq!(err_kind(set(&ctx, json!({"ifInState": "7"})).await), "stateMismatch");
        assert!(set(&ctx, json!({"ifInState": "0"})).await.is_ok());
    }
}
