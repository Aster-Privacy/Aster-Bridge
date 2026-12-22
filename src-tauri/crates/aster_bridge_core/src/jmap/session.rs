//
// Aster Communications Inc.
//
// Copyright (c) 2026 Aster Communications Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later
//
use std::sync::Arc;

use axum::extract::State;
use axum::http::{header, HeaderMap};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::json;

use super::auth::AuthedAccount;
use super::server::AppState;
use super::methods::{MAX_OBJECTS_IN_GET, MAX_OBJECTS_IN_SET};
use super::state::JmapContext;

pub const CORE_CAPABILITY: &str = "urn:ietf:params:jmap:core";
pub const MAIL_CAPABILITY: &str = "urn:ietf:params:jmap:mail";
pub const SUBMISSION_CAPABILITY: &str = "urn:ietf:params:jmap:submission";
pub const WEBSOCKET_CAPABILITY: &str = "urn:ietf:params:jmap:websocket";

fn core_capability() -> serde_json::Value {
    json!({
        "maxSizeUpload": 50_000_000u64,
        "maxConcurrentUpload": 4,
        "maxSizeRequest": 10_000_000u64,
        "maxConcurrentRequests": 4,
        "maxCallsInRequest": 32,
        "maxObjectsInGet": MAX_OBJECTS_IN_GET,
        "maxObjectsInSet": MAX_OBJECTS_IN_SET,
        "collationAlgorithms": ["i;ascii-casemap"]
    })
}

// RFC 8621 section 1.3: the server-level mail and submission capabilities are
// empty objects, and these limits belong to the account.
fn mail_account_capability() -> serde_json::Value {
    json!({
        "maxMailboxesPerEmail": 1,
        "maxMailboxDepth": null,
        "maxSizeMailboxName": crate::folders::MAX_NAME_CHARS,
        "maxSizeAttachmentsPerEmail": 50_000_000u64,
        "emailQuerySortOptions": super::methods::email::QUERY_SORT_PROPERTIES,
        "mayCreateTopLevelMailbox": true
    })
}

fn submission_account_capability() -> serde_json::Value {
    json!({
        "maxDelayedSend": 0,
        "submissionExtensions": {}
    })
}

// Everything in the Session that does not depend on which host the client used
// to reach the server. The request authority is left out on purpose: the same
// Session must carry the same state for a client on loopback and one on the LAN.
fn stable_session_content(account_id: &str, email: &str) -> serde_json::Value {
    json!({
        "capabilities": {
            CORE_CAPABILITY: core_capability(),
            MAIL_CAPABILITY: {},
            SUBMISSION_CAPABILITY: {},
            WEBSOCKET_CAPABILITY: {"supportsPush": true}
        },
        "accounts": {
            account_id: {
                "name": email,
                "isPersonal": true,
                "isReadOnly": false,
                "accountCapabilities": {
                    MAIL_CAPABILITY: mail_account_capability(),
                    SUBMISSION_CAPABILITY: submission_account_capability()
                }
            }
        },
        "primaryAccounts": {
            MAIL_CAPABILITY: account_id,
            SUBMISSION_CAPABILITY: account_id
        },
        "username": email
    })
}

/// The Session `state` and the `sessionState` of every API response (RFC 8620
/// section 2 and 3.4). It changes only when the Session content changes, never
/// when mail arrives.
pub fn compute_session_state(account_id: &str, email: &str) -> String {
    use sha2::{Digest, Sha256};
    let canonical = stable_session_content(account_id, email).to_string();
    let digest = Sha256::digest(canonical.as_bytes());
    digest[..8].iter().map(|b| format!("{:02x}", b)).collect()
}

fn request_authority(headers: &HeaderMap, port: u16) -> String {
    let host = headers.get(header::HOST).and_then(|v| v.to_str().ok());
    crate::network::current().advertised_authority(host, port)
}

pub async fn session_resource(
    _auth: AuthedAccount,
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Response {
    let authority = request_authority(&headers, state.bind_port);
    Json(build_session_for(&state.ctx, &authority, state.use_https).await).into_response()
}

pub async fn build_session_for(ctx: &Arc<JmapContext>, authority: &str, use_https: bool) -> serde_json::Value {
    let scheme = if use_https { "https" } else { "http" };
    let ws_scheme = if use_https { "wss" } else { "ws" };
    let account_id = ctx.account_id().await;
    let email = ctx.email().await;
    let session_state = compute_session_state(&account_id, &email);

    let mut session = stable_session_content(&account_id, &email);
    session["@type"] = json!("Session");
    session["capabilities"][WEBSOCKET_CAPABILITY]["url"] = json!(format!("{}://{}/jmap/ws", ws_scheme, authority));
    session["apiUrl"] = json!(format!("{}://{}/jmap/api", scheme, authority));
    session["downloadUrl"] = json!(format!("{}://{}/jmap/download/{{accountId}}/{{blobId}}/{{name}}?accept={{type}}", scheme, authority));
    session["uploadUrl"] = json!(format!("{}://{}/jmap/upload/{{accountId}}", scheme, authority));
    session["eventSourceUrl"] = json!(format!("{}://{}/jmap/eventsource?types={{types}}&closeafter={{closeafter}}&ping={{ping}}", scheme, authority));
    session["state"] = json!(session_state);
    session
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::session::Session;
    use crate::db::Database;
    use tokio::sync::{broadcast, RwLock};
    use uuid::Uuid;

    fn test_ctx(email: &str) -> (Arc<JmapContext>, String, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let db = Arc::new(Database::open_with_key(dir.path(), &[10u8; 32]).unwrap());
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
    async fn build_session_advertises_capabilities() {
        let (ctx, _a, _d) = test_ctx("user@aster.test");
        let s = build_session_for(&ctx, "127.0.0.1:9000", false).await;
        let caps = s["capabilities"].as_object().unwrap();
        assert!(caps.contains_key("urn:ietf:params:jmap:core"));
        assert!(caps.contains_key("urn:ietf:params:jmap:mail"));
        assert!(caps.contains_key("urn:ietf:params:jmap:submission"));
        assert_eq!(s["@type"], json!("Session"));
    }

    #[tokio::test]
    async fn build_session_account_keyed_by_id() {
        let (ctx, account, _d) = test_ctx("user@aster.test");
        let s = build_session_for(&ctx, "127.0.0.1:9000", false).await;
        assert!(s["accounts"].get(&account).is_some());
        assert_eq!(s["accounts"][&account]["name"], json!("user@aster.test"));
        assert_eq!(s["primaryAccounts"]["urn:ietf:params:jmap:mail"], json!(account));
        assert_eq!(s["username"], json!("user@aster.test"));
    }

    #[tokio::test]
    async fn build_session_http_urls_when_no_tls() {
        let (ctx, _a, _d) = test_ctx("user@aster.test");
        let s = build_session_for(&ctx, "127.0.0.1:12345", false).await;
        assert_eq!(s["apiUrl"], json!("http://127.0.0.1:12345/jmap/api"));
        let ws = s["capabilities"]["urn:ietf:params:jmap:websocket"]["url"]
            .as_str()
            .unwrap();
        assert!(ws.starts_with("ws://127.0.0.1:12345/jmap/ws"));
    }

    #[tokio::test]
    async fn build_session_https_urls_when_tls() {
        let (ctx, _a, _d) = test_ctx("user@aster.test");
        let s = build_session_for(&ctx, "127.0.0.1:443", true).await;
        assert!(s["apiUrl"].as_str().unwrap().starts_with("https://"));
        assert!(s["downloadUrl"].as_str().unwrap().starts_with("https://"));
        let ws = s["capabilities"]["urn:ietf:params:jmap:websocket"]["url"]
            .as_str()
            .unwrap();
        assert!(ws.starts_with("wss://"));
    }

    #[tokio::test]
    async fn build_session_for_uses_the_given_authority() {
        let (ctx, _a, _d) = test_ctx("user@aster.test");
        let s = build_session_for(&ctx, "192.168.1.5:1080", true).await;
        assert_eq!(s["apiUrl"], json!("https://192.168.1.5:1080/jmap/api"));
        assert_eq!(s["uploadUrl"], json!("https://192.168.1.5:1080/jmap/upload/{accountId}"));
        let ws = s["capabilities"]["urn:ietf:params:jmap:websocket"]["url"]
            .as_str()
            .unwrap();
        assert_eq!(ws, "wss://192.168.1.5:1080/jmap/ws");
    }

    #[test]
    fn loopback_mode_ignores_the_host_header() {
        let mut headers = HeaderMap::new();
        headers.insert(header::HOST, "192.168.1.5:1080".parse().unwrap());
        assert_eq!(
            crate::network::NetworkPolicy::loopback().advertised_authority(
                headers.get(header::HOST).and_then(|v| v.to_str().ok()),
                1080
            ),
            "127.0.0.1:1080"
        );
    }

    #[tokio::test]
    async fn session_state_is_stable_when_mail_changes() {
        let (ctx, _a, _d) = test_ctx("user@aster.test");
        let before = build_session_for(&ctx, "127.0.0.1:80", false).await;
        ctx.db.jmap_state_bump("Email").unwrap();
        ctx.db.jmap_state_bump("Thread").unwrap();
        ctx.db.jmap_state_bump("Mailbox").unwrap();
        let after = build_session_for(&ctx, "127.0.0.1:80", false).await;
        assert!(!before["state"].as_str().unwrap().is_empty());
        assert_eq!(before["state"], after["state"]);
        assert_eq!(before, after);
    }

    #[tokio::test]
    async fn session_state_does_not_depend_on_the_request_host() {
        let (ctx, _a, _d) = test_ctx("user@aster.test");
        let local = build_session_for(&ctx, "127.0.0.1:80", false).await;
        let lan = build_session_for(&ctx, "192.168.1.5:1080", true).await;
        assert_ne!(local["apiUrl"], lan["apiUrl"]);
        assert_eq!(local["state"], lan["state"]);
    }

    #[test]
    fn session_state_changes_with_the_account_or_username() {
        let base = compute_session_state("acct-1", "user@aster.test");
        assert_eq!(base, compute_session_state("acct-1", "user@aster.test"));
        assert_ne!(base, compute_session_state("acct-2", "user@aster.test"));
        assert_ne!(base, compute_session_state("acct-1", "other@aster.test"));
    }

    #[tokio::test]
    async fn api_response_session_state_matches_the_session() {
        let (ctx, _a, _d) = test_ctx("user@aster.test");
        let session = build_session_for(&ctx, "127.0.0.1:80", false).await;
        let body = json!({
            "using": [CORE_CAPABILITY],
            "methodCalls": [["Core/echo", {}, "c0"]]
        });
        let first = crate::jmap::dispatcher::dispatch_request(&ctx, body.clone()).await.ok().unwrap();
        ctx.db.jmap_state_bump("Email").unwrap();
        let second = crate::jmap::dispatcher::dispatch_request(&ctx, body).await.ok().unwrap();
        assert_eq!(first["sessionState"], session["state"]);
        assert_eq!(second["sessionState"], session["state"]);
    }

    #[tokio::test]
    async fn mail_and_submission_limits_live_in_the_account_capabilities() {
        let (ctx, account, _d) = test_ctx("user@aster.test");
        let s = build_session_for(&ctx, "127.0.0.1:80", false).await;
        assert_eq!(s["capabilities"][MAIL_CAPABILITY], json!({}));
        assert_eq!(s["capabilities"][SUBMISSION_CAPABILITY], json!({}));
        let acct = &s["accounts"][&account]["accountCapabilities"];
        let mail = &acct[MAIL_CAPABILITY];
        for key in [
            "maxMailboxesPerEmail",
            "maxMailboxDepth",
            "maxSizeMailboxName",
            "maxSizeAttachmentsPerEmail",
            "emailQuerySortOptions",
            "mayCreateTopLevelMailbox",
        ] {
            assert!(mail.get(key).is_some(), "missing {} in the mail account capability", key);
        }
        assert_eq!(acct[SUBMISSION_CAPABILITY]["maxDelayedSend"], json!(0));
        assert_eq!(acct[SUBMISSION_CAPABILITY]["submissionExtensions"], json!({}));
        assert!(s["capabilities"][CORE_CAPABILITY]["maxObjectsInGet"].is_u64());
        assert_eq!(s["capabilities"][WEBSOCKET_CAPABILITY]["supportsPush"], json!(true));
    }

    #[tokio::test]
    async fn one_mailbox_per_email_is_advertised() {
        let (ctx, account, _d) = test_ctx("user@aster.test");
        let s = build_session_for(&ctx, "127.0.0.1:80", false).await;
        assert_eq!(
            s["accounts"][&account]["accountCapabilities"][MAIL_CAPABILITY]["maxMailboxesPerEmail"],
            json!(1)
        );
    }

    #[tokio::test]
    async fn advertised_sort_options_are_the_ones_email_query_honours() {
        let (ctx, account, _d) = test_ctx("user@aster.test");
        let s = build_session_for(&ctx, "127.0.0.1:80", false).await;
        let options = s["accounts"][&account]["accountCapabilities"][MAIL_CAPABILITY]["emailQuerySortOptions"]
            .as_array()
            .unwrap();
        assert!(!options.is_empty());
        for option in options {
            assert!(
                crate::jmap::methods::email::sort_is_honoured(option.as_str().unwrap()),
                "{} is advertised but Email/query ignores it",
                option
            );
        }
    }

    #[tokio::test]
    async fn advertised_object_limits_match_what_the_methods_enforce() {
        let (ctx, account, _d) = test_ctx("user@aster.test");
        let s = build_session_for(&ctx, "127.0.0.1:80", false).await;
        let core = &s["capabilities"][CORE_CAPABILITY];
        assert_eq!(core["maxObjectsInGet"], json!(MAX_OBJECTS_IN_GET));
        assert_eq!(core["maxObjectsInSet"], json!(MAX_OBJECTS_IN_SET));

        let too_many_get: Vec<String> = (0..=MAX_OBJECTS_IN_GET).map(|i| format!("id-{}", i)).collect();
        let too_many_set: serde_json::Map<String, serde_json::Value> =
            (0..=MAX_OBJECTS_IN_SET).map(|i| (format!("c{}", i), json!({}))).collect();
        let body = json!({
            "using": [CORE_CAPABILITY, MAIL_CAPABILITY],
            "methodCalls": [
                ["Email/get", {"accountId": account, "ids": too_many_get}, "g1"],
                ["Mailbox/get", {"accountId": account, "ids": too_many_get}, "g2"],
                ["Thread/get", {"accountId": account, "ids": too_many_get}, "g3"],
                ["Mailbox/set", {"accountId": account, "create": too_many_set}, "s1"],
                ["Email/set", {"accountId": account, "create": too_many_set}, "s2"],
                ["Email/import", {"accountId": account, "emails": too_many_set}, "s3"]
            ]
        });
        let res = crate::jmap::dispatcher::dispatch_request(&ctx, body).await.ok().unwrap();
        for response in res["methodResponses"].as_array().unwrap() {
            assert_eq!(response[0], json!("error"), "{:?}", response);
            assert_eq!(response[1]["type"], json!("requestTooLarge"), "{:?}", response);
        }
    }

    #[tokio::test]
    async fn build_session_download_url_has_placeholders() {
        let (ctx, _a, _d) = test_ctx("user@aster.test");
        let s = build_session_for(&ctx, "127.0.0.1:80", false).await;
        let url = s["downloadUrl"].as_str().unwrap();
        assert!(url.contains("{accountId}"));
        assert!(url.contains("{blobId}"));
        assert!(url.contains("{name}"));
        assert!(url.contains("{type}"));
    }
}
