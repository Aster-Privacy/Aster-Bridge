//
// Aster Communications Inc.
//
// Copyright (c) 2026 Aster Communications Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later
//
use std::net::SocketAddr;
use std::sync::Arc;

use axum::extract::{ConnectInfo, DefaultBodyLimit, FromRef};
use axum::http::{header, StatusCode};
use axum::middleware::{self, Next};
use axum::response::Response;
use axum::routing::{get, post};
use axum::{extract::Request, Router};
use tokio::sync::{broadcast, RwLock};

use crate::api_client::ApiClient;
use crate::auth::app_passwords::AppPasswords;
use crate::auth::session::Session;
use crate::db::Database;

use super::auth::JmapAuth;
use super::state::{JmapContext, StateChange};

#[derive(Clone)]
pub struct AppState {
    pub ctx: Arc<JmapContext>,
    pub auth: Arc<JmapAuth>,
    pub bind_port: u16,
    pub use_https: bool,
    pub shutdown: crate::shutdown::ConnectionShutdown,
}

impl FromRef<AppState> for Arc<JmapAuth> {
    fn from_ref(s: &AppState) -> Self {
        s.auth.clone()
    }
}

impl FromRef<AppState> for Arc<JmapContext> {
    fn from_ref(s: &AppState) -> Self {
        s.ctx.clone()
    }
}

pub async fn run(
    addr: &str,
    session: Arc<RwLock<Session>>,
    db: Arc<Database>,
    client: Arc<ApiClient>,
    passwords: Arc<AppPasswords>,
    broadcaster: broadcast::Sender<StateChange>,
    tls_config: Option<Arc<rustls::ServerConfig>>,
) -> Result<(), String> {
    let sock_addr: SocketAddr = addr
        .parse()
        .map_err(|e: std::net::AddrParseError| e.to_string())?;

    if let Some(cfg) = tls_config {
        let app = build_app(
            session,
            db,
            client,
            passwords,
            broadcaster,
            sock_addr.port(),
            true,
        );
        let listener = crate::port_picker::bind_loopback_listener(addr)
            .await
            .map_err(|e| format!("bind {} failed: {}", sock_addr, e))?;
        tracing::info!("JMAP server listening on https://{}", sock_addr);
        return crate::http_listener::serve(listener, crate::conn_limit::Protocol::Jmap, app, Some(cfg)).await;
    }

    let listener = crate::port_picker::bind_loopback_listener(addr)
        .await
        .map_err(|e| format!("bind {} failed: {}", sock_addr, e))?;

    serve(listener, session, db, client, passwords, broadcaster).await
}

pub async fn serve(
    listener: tokio::net::TcpListener,
    session: Arc<RwLock<Session>>,
    db: Arc<Database>,
    client: Arc<ApiClient>,
    passwords: Arc<AppPasswords>,
    broadcaster: broadcast::Sender<StateChange>,
) -> Result<(), String> {
    let sock_addr = listener.local_addr().map_err(|e| e.to_string())?;
    let app = build_app(
        session,
        db,
        client,
        passwords,
        broadcaster,
        sock_addr.port(),
        false,
    );

    tracing::info!("JMAP server listening on http://{}", sock_addr);

    crate::http_listener::serve(listener, crate::conn_limit::Protocol::Jmap, app, None).await
}

fn build_app(
    session: Arc<RwLock<Session>>,
    db: Arc<Database>,
    client: Arc<ApiClient>,
    passwords: Arc<AppPasswords>,
    broadcaster: broadcast::Sender<StateChange>,
    bind_port: u16,
    use_https: bool,
) -> Router {
    let _ = db.seed_jmap_mailboxes();

    let auth = Arc::new(JmapAuth {
        passwords,
        session: session.clone(),
    });

    let ctx = JmapContext::new(session, db, client, broadcaster);

    let shutdown = crate::shutdown::current();
    let state = AppState {
        ctx,
        auth,
        bind_port,
        use_https,
        shutdown: shutdown.clone(),
    };

    Router::new()
        .route("/.well-known/jmap", get(super::session::session_resource))
        .route("/jmap/session", get(super::session::session_resource))
        .route(
            "/jmap/api",
            post(super::dispatcher::handle)
                .layer(DefaultBodyLimit::max(super::dispatcher::MAX_SIZE_REQUEST)),
        )
        .route(
            "/jmap/upload/:account_id",
            post(super::blob::upload).layer(DefaultBodyLimit::max(super::blob::MAX_SIZE_UPLOAD)),
        )
        .route(
            "/jmap/download/:account_id/:blob_id/:name",
            get(super::blob::download),
        )
        .route("/jmap/eventsource", get(super::sse::eventsource))
        .route("/jmap/ws", get(super::ws::ws_upgrade))
        .layer(middleware::from_fn(move |req, next| host_guard(req, next, bind_port, use_https)))
        .layer(middleware::from_fn(loopback_only))
        .layer(middleware::from_fn_with_state(shutdown, crate::shutdown::hold_request))
        .with_state(state)
}

async fn loopback_only(req: Request, next: Next) -> Response {
    match req.extensions().get::<ConnectInfo<SocketAddr>>().cloned() {
        Some(ConnectInfo(addr)) if crate::network::current().peer_allowed(addr.ip()) => next.run(req).await,
        _ => (StatusCode::FORBIDDEN, "loopback only").into_response(),
    }
}

async fn host_guard(req: Request, next: Next, port: u16, use_https: bool) -> Response {
    let host = req
        .headers()
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let policy = crate::network::current();
    if !policy.host_allowed(host, port) {
        return (StatusCode::FORBIDDEN, "bad host").into_response();
    }

    let path = req.uri().path();
    let is_sensitive = matches!(
        path,
        "/.well-known/jmap" | "/jmap/session" | "/jmap/api" | "/jmap/eventsource" | "/jmap/ws"
    ) || path.starts_with("/jmap/upload")
        || path.starts_with("/jmap/download");

    if let Some(origin) = req.headers().get(header::ORIGIN).and_then(|v| v.to_str().ok()) {
        let scheme = if use_https { "https" } else { "http" };
        if !policy.origin_allowed(origin, scheme, port) {
            return (StatusCode::FORBIDDEN, "bad origin").into_response();
        }
    }
    if is_sensitive {
        if let Some(sfs) = req
            .headers()
            .get("sec-fetch-site")
            .and_then(|v| v.to_str().ok())
        {
            if !sfs.eq_ignore_ascii_case("same-origin") && !sfs.eq_ignore_ascii_case("none") {
                return (StatusCode::FORBIDDEN, "cross-site request blocked").into_response();
            }
        }
    }

    next.run(req).await
}

use axum::response::IntoResponse;

#[cfg(test)]
mod e2e_tests {
    use super::*;
    use crate::auth::session::Session;
    use base64::Engine;
    use serde_json::json;
    use std::time::Duration;
    use uuid::Uuid;

    async fn account_of(base: &str, auth: &str) -> String {
        let session: serde_json::Value = reqwest::Client::new()
            .get(format!("{}/jmap/session", base))
            .header("authorization", auth)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        session["primaryAccounts"]["urn:ietf:params:jmap:mail"]
            .as_str()
            .unwrap()
            .to_string()
    }

    async fn with_account(base: &str, auth: &str, mut body: serde_json::Value) -> serde_json::Value {
        let account = account_of(base, auth).await;
        for call in body["methodCalls"].as_array_mut().unwrap() {
            let args = call[1].as_object_mut().unwrap();
            args.entry("accountId").or_insert_with(|| json!(account));
        }
        body
    }

    async fn start_server() -> (String, String, tempfile::TempDir) {
        let (base, auth, dir, _passwords, _id, _tx) = start_server_full().await;
        (base, auth, dir)
    }

    async fn start_server_with_passwords(
    ) -> (String, String, tempfile::TempDir, Arc<AppPasswords>, String) {
        let (base, auth, dir, passwords, pw_id, _tx) = start_server_full().await;
        (base, auth, dir, passwords, pw_id)
    }

    async fn start_server_with_broadcaster(
    ) -> (String, String, tempfile::TempDir, broadcast::Sender<StateChange>) {
        let (base, auth, dir, _passwords, _id, tx) = start_server_full().await;
        (base, auth, dir, tx)
    }

    async fn start_server_full() -> (
        String,
        String,
        tempfile::TempDir,
        Arc<AppPasswords>,
        String,
        broadcast::Sender<StateChange>,
    ) {
        let (base, auth, dir, passwords, pw_id, tx, _task) =
            start_server_scoped(crate::shutdown::ConnectionShutdown::never()).await;
        (base, auth, dir, passwords, pw_id, tx)
    }

    async fn start_server_scoped(
        shutdown: crate::shutdown::ConnectionShutdown,
    ) -> (
        String,
        String,
        tempfile::TempDir,
        Arc<AppPasswords>,
        String,
        broadcast::Sender<StateChange>,
        tokio::task::JoinHandle<()>,
    ) {
        start_server_with(shutdown, ApiClient::new(), None).await
    }

    async fn start_server_with(
        shutdown: crate::shutdown::ConnectionShutdown,
        api: ApiClient,
        identity_key: Option<&str>,
    ) -> (
        String,
        String,
        tempfile::TempDir,
        Arc<AppPasswords>,
        String,
        broadcast::Sender<StateChange>,
        tokio::task::JoinHandle<()>,
    ) {
        let dir = tempfile::tempdir().unwrap();
        let db = Arc::new(Database::open_with_key(dir.path(), &[7u8; 32]).unwrap());
        let _ = db.seed_jmap_mailboxes();

        let passwords = Arc::new(AppPasswords::new(db.clone()));
        let pw_id = passwords.store("test", "abcd-efgh-ijkl-mnop").unwrap();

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

        let client = Arc::new(api);
        let basic = base64::engine::general_purpose::STANDARD
            .encode(b"tester@aster.test:abcd-efgh-ijkl-mnop");
        let auth = format!("Basic {}", basic);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url_base = format!("http://{}", listener.local_addr().unwrap());
        let (tx, _rx) = broadcast::channel(8);
        let (s, d, c, p, t) = (session.clone(), db.clone(), client.clone(), passwords.clone(), tx.clone());
        let task = tokio::spawn(shutdown.scope(async move {
            let _ = serve(listener, s, d, c, p, t).await;
        }));
        for _ in 0..200 {
            if reqwest::get(format!("{}/.well-known/jmap", url_base)).await.is_ok() {
                return (url_base, auth, dir, passwords, pw_id, tx, task);
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        panic!("jmap test server did not become ready")
    }

    #[tokio::test]
    async fn well_known_serves_the_complete_session() {
        let (base, auth, _dir) = start_server().await;
        let r = reqwest::Client::new()
            .get(format!("{}/.well-known/jmap", base))
            .header("authorization", auth)
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 200);
        let v: serde_json::Value = r.json().await.unwrap();
        assert_eq!(v["@type"], "Session");
        assert!(v.get("redirectUrl").is_none());
        assert_eq!(v["username"], "tester@aster.test");
        assert!(v["capabilities"]["urn:ietf:params:jmap:core"].is_object());
        assert!(v["apiUrl"].as_str().unwrap().ends_with("/jmap/api"));
        assert!(v["uploadUrl"].as_str().unwrap().contains("/jmap/upload/{accountId}"));
        assert!(v["downloadUrl"].as_str().unwrap().contains("/jmap/download/"));
        assert!(v["eventSourceUrl"].as_str().unwrap().contains("/jmap/eventsource?"));
    }

    #[tokio::test]
    async fn well_known_and_session_resource_return_the_same_session() {
        let (base, auth, _dir) = start_server().await;
        let http = reqwest::Client::new();
        let mut bodies = Vec::new();
        for path in ["/.well-known/jmap", "/jmap/session"] {
            let r = http
                .get(format!("{}{}", base, path))
                .header("authorization", auth.clone())
                .send()
                .await
                .unwrap();
            assert_eq!(r.status(), 200);
            bodies.push(r.json::<serde_json::Value>().await.unwrap());
        }
        assert_eq!(bodies[0], bodies[1]);
    }

    #[tokio::test]
    async fn well_known_requires_auth() {
        let (base, _auth, _dir) = start_server().await;
        let http = reqwest::Client::new();
        let r = http
            .get(format!("{}/.well-known/jmap", base))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 401);
        assert!(r.headers().contains_key("www-authenticate"));
        let wrong = format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD.encode(b"tester@aster.test:wrong-wrong-wrong-wrong")
        );
        let r = http
            .get(format!("{}/.well-known/jmap", base))
            .header("authorization", wrong)
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 401);
    }

    #[tokio::test]
    async fn well_known_blocks_cross_site_browser_requests() {
        let (base, auth, _dir) = start_server().await;
        let r = reqwest::Client::new()
            .get(format!("{}/.well-known/jmap", base))
            .header("authorization", auth)
            .header("sec-fetch-site", "cross-site")
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 403);
    }

    #[tokio::test]
    async fn session_requires_auth() {
        let (base, _auth, _dir) = start_server().await;
        let r = reqwest::get(format!("{}/jmap/session", base))
            .await
            .unwrap();
        assert_eq!(r.status(), 401);
        assert!(r.headers().contains_key("www-authenticate"));
    }

    #[tokio::test]
    async fn revoked_app_password_is_rejected_on_next_request() {
        let (base, auth, _dir, passwords, pw_id) = start_server_with_passwords().await;
        let http = reqwest::Client::new();
        for _ in 0..2 {
            let r = http
                .get(format!("{}/jmap/session", base))
                .header("authorization", auth.clone())
                .send()
                .await
                .unwrap();
            assert_eq!(r.status(), 200);
        }
        passwords.delete(&pw_id).unwrap();
        let r = http
            .get(format!("{}/jmap/session", base))
            .header("authorization", auth)
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 401);
    }

    #[tokio::test]
    async fn session_with_auth_returns_capabilities() {
        let (base, auth, _dir) = start_server().await;
        let r = reqwest::Client::new()
            .get(format!("{}/jmap/session", base))
            .header("authorization", auth)
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 200);
        let v: serde_json::Value = r.json().await.unwrap();
        assert_eq!(v["username"], "tester@aster.test");
        assert!(v["capabilities"]["urn:ietf:params:jmap:core"].is_object());
        assert!(v["capabilities"]["urn:ietf:params:jmap:mail"].is_object());
        assert!(v["apiUrl"].as_str().unwrap().ends_with("/jmap/api"));
    }

    #[tokio::test]
    async fn mailbox_get_returns_seeded_folders() {
        let (base, auth, _dir) = start_server().await;
        let body = json!({
            "using": ["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:mail"],
            "methodCalls": [["Mailbox/get", {}, "c0"]]
        });
        let body = with_account(&base, &auth, body).await;
        let r = reqwest::Client::new()
            .post(format!("{}/jmap/api", base))
            .header("authorization", auth)
            .json(&body)
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 200);
        let v: serde_json::Value = r.json().await.unwrap();
        let resp = &v["methodResponses"][0];
        assert_eq!(resp[0], "Mailbox/get");
        assert_eq!(resp[2], "c0");
        let list = resp[1]["list"].as_array().unwrap();
        assert!(!list.is_empty(), "expected seeded mailboxes");
        let names: Vec<String> = list
            .iter()
            .map(|m| m["name"].as_str().unwrap_or("").to_string())
            .collect();
        assert!(names.iter().any(|n| n == "Inbox"));
    }

    #[tokio::test]
    async fn unknown_capability_rejected() {
        let (base, auth, _dir) = start_server().await;
        let body = json!({
            "using": ["urn:ietf:params:jmap:bogus"],
            "methodCalls": [["Mailbox/get", {}, "c0"]]
        });
        let r = reqwest::Client::new()
            .post(format!("{}/jmap/api", base))
            .header("authorization", auth)
            .json(&body)
            .send()
            .await
            .unwrap();
        let v: serde_json::Value = r.json().await.unwrap();
        assert_eq!(v["type"], "urn:ietf:params:jmap:error:unknownCapability");
    }

    async fn post_session_api(base: &str, auth: &str, body: serde_json::Value) -> serde_json::Value {
        let r = reqwest::Client::new()
            .post(format!("{}/jmap/api", base))
            .header("authorization", auth)
            .json(&body)
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 200);
        r.json().await.unwrap()
    }

    #[tokio::test]
    async fn core_echo_returns_its_arguments_unchanged() {
        let (base, auth, _dir) = start_server().await;
        let args = json!({"hello": true, "list": [1, "two", null], "nested": {"a": {}}});
        let v = post_session_api(
            &base,
            &auth,
            json!({
                "using": ["urn:ietf:params:jmap:core"],
                "methodCalls": [["Core/echo", args, "c0"]]
            }),
        )
        .await;
        assert_eq!(v["methodResponses"][0], json!(["Core/echo", args, "c0"]));
    }

    #[tokio::test]
    async fn core_echo_needs_the_core_capability_in_using() {
        let (base, auth, _dir) = start_server().await;
        let v = post_session_api(
            &base,
            &auth,
            json!({
                "using": ["urn:ietf:params:jmap:mail"],
                "methodCalls": [["Core/echo", {}, "c0"]]
            }),
        )
        .await;
        assert_eq!(v["methodResponses"][0][0], "error");
        assert_eq!(v["methodResponses"][0][1]["type"], "unknownMethod");
    }

    #[tokio::test]
    async fn websocket_capability_is_accepted_in_using() {
        let (base, auth, _dir) = start_server().await;
        let v = post_session_api(
            &base,
            &auth,
            json!({
                "using": ["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:websocket"],
                "methodCalls": [["Core/echo", {"ok": 1}, "c0"]]
            }),
        )
        .await;
        assert_eq!(v["methodResponses"][0], json!(["Core/echo", {"ok": 1}, "c0"]));
    }

    #[tokio::test]
    async fn api_session_state_matches_the_session_document() {
        let (base, auth, _dir) = start_server().await;
        let session: serde_json::Value = reqwest::Client::new()
            .get(format!("{}/jmap/session", base))
            .header("authorization", auth.clone())
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let v = post_session_api(
            &base,
            &auth,
            json!({
                "using": ["urn:ietf:params:jmap:core"],
                "methodCalls": [["Core/echo", {}, "c0"]]
            }),
        )
        .await;
        assert_eq!(v["sessionState"], session["state"]);
        let account = session["primaryAccounts"]["urn:ietf:params:jmap:mail"].as_str().unwrap();
        assert!(session["accounts"][account]["accountCapabilities"]["urn:ietf:params:jmap:mail"]["maxMailboxesPerEmail"] == 1);
    }

    #[tokio::test]
    async fn back_reference_resolves() {
        let (base, auth, _dir) = start_server().await;
        let body = json!({
            "using": ["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:mail"],
            "methodCalls": [
                ["Mailbox/query", {}, "c0"],
                ["Mailbox/get", {
                    "#ids": {"resultOf": "c0", "name": "Mailbox/query", "path": "/ids"}
                }, "c1"]
            ]
        });
        let body = with_account(&base, &auth, body).await;
        let r = reqwest::Client::new()
            .post(format!("{}/jmap/api", base))
            .header("authorization", auth)
            .json(&body)
            .send()
            .await
            .unwrap();
        let v: serde_json::Value = r.json().await.unwrap();
        let second = &v["methodResponses"][1];
        assert_eq!(second[0], "Mailbox/get");
        assert!(!second[1]["list"].as_array().unwrap().is_empty());
    }

    #[tokio::test]
    async fn identity_get_returns_email() {
        let (base, auth, _dir) = start_server().await;
        let body = json!({
            "using": ["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:submission"],
            "methodCalls": [["Identity/get", {}, "c0"]]
        });
        let body = with_account(&base, &auth, body).await;
        let r = reqwest::Client::new()
            .post(format!("{}/jmap/api", base))
            .header("authorization", auth)
            .json(&body)
            .send()
            .await
            .unwrap();
        let v: serde_json::Value = r.json().await.unwrap();
        let list = v["methodResponses"][0][1]["list"].as_array().unwrap();
        assert_eq!(list[0]["email"], "tester@aster.test");
    }

    async fn start_server_with_db() -> (String, String, Arc<Database>, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let db = Arc::new(Database::open_with_key(dir.path(), &[7u8; 32]).unwrap());
        let _ = db.seed_jmap_mailboxes();
        let passwords = Arc::new(AppPasswords::new(db.clone()));
        let _ = passwords.store("test", "abcd-efgh-ijkl-mnop").unwrap();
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
        let client = Arc::new(ApiClient::new());
        let basic = base64::engine::general_purpose::STANDARD
            .encode(b"tester@aster.test:abcd-efgh-ijkl-mnop");
        let auth = format!("Basic {}", basic);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url_base = format!("http://{}", listener.local_addr().unwrap());
        let (tx, _rx) = broadcast::channel(8);
        let (s, d, c, p) = (session.clone(), db.clone(), client.clone(), passwords.clone());
        tokio::spawn(async move {
            let _ = serve(listener, s, d, c, p, tx).await;
        });
        for _ in 0..200 {
            if reqwest::get(format!("{}/.well-known/jmap", url_base)).await.is_ok() {
                return (url_base, auth, db, dir);
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        panic!("jmap test server did not become ready");
    }

    fn seed_message(db: &Database, id: &str, folder: &str, subject: &str, body: &str) {
        db.upsert_cached_message(
            id,
            folder,
            Some(subject),
            Some("alice@example.com"),
            Some("tester@aster.test"),
            Some("2026-05-21T10:00:00Z"),
            (subject.len() + body.len()) as i64,
            Some(body),
            Some(&format!(
                "From: alice@example.com\r\nTo: tester@aster.test\r\nSubject: {}\r\nDate: Wed, 21 May 2026 10:00:00 +0000\r\nMessage-ID: <{}@test>\r\n",
                subject, id
            )),
        )
        .unwrap();
    }

    #[tokio::test]
    async fn wrong_password_rejected() {
        let (base, _good, _dir) = start_server().await;
        let bad = base64::engine::general_purpose::STANDARD
            .encode(b"tester@aster.test:wrong-pass-here");
        let r = reqwest::Client::new()
            .get(format!("{}/jmap/session", base))
            .header("authorization", format!("Basic {}", bad))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 401);
    }

    #[tokio::test]
    async fn wrong_username_rejected() {
        let (base, _good, _dir) = start_server().await;
        let bad = base64::engine::general_purpose::STANDARD
            .encode(b"mallory@evil.example:abcd-efgh-ijkl-mnop");
        let r = reqwest::Client::new()
            .get(format!("{}/jmap/session", base))
            .header("authorization", format!("Basic {}", bad))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 401);
    }

    #[tokio::test]
    async fn malformed_basic_rejected() {
        let (base, _auth, _dir) = start_server().await;
        for header_val in [
            "Bearer abcdef",
            "Basic ###not-base64###",
            "Basic dGVzdGVy",
            "",
        ] {
            let mut req = reqwest::Client::new().get(format!("{}/jmap/session", base));
            if !header_val.is_empty() {
                req = req.header("authorization", header_val);
            }
            let r = req.send().await.unwrap();
            assert_eq!(r.status(), 401, "header={}", header_val);
        }
    }

    async fn post_api(
        base: &str,
        auth: &str,
        content_type: Option<&str>,
        body: Vec<u8>,
    ) -> (u16, Option<String>, serde_json::Value) {
        let mut req = reqwest::Client::new()
            .post(format!("{}/jmap/api", base))
            .header("authorization", auth);
        if let Some(ct) = content_type {
            req = req.header("content-type", ct);
        }
        let r = req.body(body).send().await.unwrap();
        let status = r.status().as_u16();
        let ct = r
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .map(String::from);
        let v = r.json().await.unwrap_or(serde_json::Value::Null);
        (status, ct, v)
    }

    #[tokio::test]
    async fn api_text_plain_is_a_not_json_problem() {
        let (base, auth, _dir) = start_server().await;
        for ct in [Some("text/plain"), None] {
            let (status, ct, v) = post_api(&base, &auth, ct, b"{}".to_vec()).await;
            assert_eq!(status, 400);
            assert_eq!(ct.as_deref(), Some("application/problem+json"));
            assert_eq!(v["type"], "urn:ietf:params:jmap:error:notJSON");
            assert_eq!(v["status"], 400);
        }
    }

    #[tokio::test]
    async fn api_json_content_type_may_carry_a_charset() {
        let (base, auth, _dir) = start_server().await;
        let body = json!({"using": ["urn:ietf:params:jmap:core"], "methodCalls": []});
        let (status, ct, v) = post_api(
            &base,
            &auth,
            Some("application/json; charset=utf-8"),
            body.to_string().into_bytes(),
        )
        .await;
        assert_eq!(status, 200);
        assert_eq!(ct.as_deref(), Some("application/json"));
        assert!(v["methodResponses"].as_array().unwrap().is_empty());
    }

    #[tokio::test]
    async fn api_unparseable_body_is_a_not_json_problem() {
        let (base, auth, _dir) = start_server().await;
        for raw in [&b"{not json"[..], b"", b"\xff\xfe"] {
            let (status, ct, v) =
                post_api(&base, &auth, Some("application/json"), raw.to_vec()).await;
            assert_eq!(status, 400, "{:?}", raw);
            assert_eq!(ct.as_deref(), Some("application/problem+json"));
            assert_eq!(v["type"], "urn:ietf:params:jmap:error:notJSON");
        }
    }

    #[tokio::test]
    async fn api_json_that_is_not_a_request_is_a_not_request_problem() {
        let (base, auth, _dir) = start_server().await;
        for raw in [
            json!([1, 2]),
            json!("x"),
            json!({}),
            json!({"using": [], "methodCalls": "x"}),
            json!({"using": [], "methodCalls": [["Mailbox/get", {}]]}),
            json!({"using": [], "methodCalls": [[1, {}, "c0"]]}),
            json!({"using": [], "methodCalls": [["Mailbox/get", {}, 7]]}),
        ] {
            let (status, ct, v) = post_api(
                &base,
                &auth,
                Some("application/json"),
                raw.to_string().into_bytes(),
            )
            .await;
            assert_eq!(status, 400, "{}", raw);
            assert_eq!(ct.as_deref(), Some("application/problem+json"), "{}", raw);
            assert_eq!(v["type"], "urn:ietf:params:jmap:error:notRequest", "{}", raw);
            assert_eq!(v["status"], 400);
        }
    }

    #[tokio::test]
    async fn api_too_many_calls_is_a_limit_problem_naming_the_limit() {
        let (base, auth, _dir) = start_server().await;
        let calls: Vec<serde_json::Value> = (0..33)
            .map(|i| json!(["Mailbox/get", {"accountId": "x"}, format!("c{}", i)]))
            .collect();
        let body = json!({"using": ["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:mail"], "methodCalls": calls});
        let (status, ct, v) =
            post_api(&base, &auth, Some("application/json"), body.to_string().into_bytes()).await;
        assert_eq!(status, 400);
        assert_eq!(ct.as_deref(), Some("application/problem+json"));
        assert_eq!(v["type"], "urn:ietf:params:jmap:error:limit");
        assert_eq!(v["limit"], "maxCallsInRequest");
    }

    #[tokio::test]
    async fn api_oversized_body_is_a_limit_problem_naming_the_limit() {
        let (base, auth, _dir) = start_server().await;
        let mut raw = br#"{"using":[],"methodCalls":[],"pad":""#.to_vec();
        raw.resize(10_000_001, b'a');
        raw.extend_from_slice(br#""}"#);
        let (status, ct, v) = post_api(&base, &auth, Some("application/json"), raw).await;
        assert_eq!(status, 400);
        assert_eq!(ct.as_deref(), Some("application/problem+json"));
        assert_eq!(v["type"], "urn:ietf:params:jmap:error:limit");
        assert_eq!(v["limit"], "maxSizeRequest");
        assert_eq!(v["status"], 400);
    }

    #[tokio::test]
    async fn api_unknown_capability_is_problem_json() {
        let (base, auth, _dir) = start_server().await;
        let body = json!({"using": ["urn:example:bogus"], "methodCalls": []});
        let (status, ct, v) =
            post_api(&base, &auth, Some("application/json"), body.to_string().into_bytes()).await;
        assert_eq!(status, 400);
        assert_eq!(ct.as_deref(), Some("application/problem+json"));
        assert_eq!(v["type"], "urn:ietf:params:jmap:error:unknownCapability");
    }

    #[tokio::test]
    async fn api_call_without_account_id_is_invalid_arguments_and_the_rest_still_run() {
        let (base, auth, _dir) = start_server().await;
        let account = account_of(&base, &auth).await;
        let body = json!({
            "using": ["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:mail"],
            "methodCalls": [
                ["Mailbox/get", {}, "c0"],
                ["Mailbox/get", {"accountId": "other"}, "c1"],
                ["Mailbox/get", {"accountId": account}, "c2"],
            ]
        });
        let (status, _, v) =
            post_api(&base, &auth, Some("application/json"), body.to_string().into_bytes()).await;
        assert_eq!(status, 200);
        let r = &v["methodResponses"];
        assert_eq!(r[0][1]["type"], "invalidArguments");
        assert_eq!(r[1][1]["type"], "accountNotFound");
        assert_eq!(r[2][0], "Mailbox/get");
    }

    #[tokio::test]
    async fn api_cross_site_blocked() {
        let (base, auth, _dir) = start_server().await;
        let r = reqwest::Client::new()
            .post(format!("{}/jmap/api", base))
            .header("authorization", auth)
            .header("content-type", "application/json")
            .header("sec-fetch-site", "cross-site")
            .body("{}")
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 403);
    }

    #[tokio::test]
    async fn email_get_and_query_against_seeded() {
        let (base, auth, db, _dir) = start_server_with_db().await;
        seed_message(&db, "m1", "Inbox", "Welcome to Aster", "Hello world body text");
        seed_message(&db, "m2", "Inbox", "Receipt #1234", "Thanks for your purchase");
        seed_message(&db, "m3", "Sent", "Re: hello", "thread reply body");

        let body = json!({
            "using": ["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:mail"],
            "methodCalls": [
                ["Email/query", {"sort": [{"property":"receivedAt","isAscending":false}]}, "c0"],
                ["Email/get", {
                    "#ids": {"resultOf":"c0","name":"Email/query","path":"/ids"},
                    "properties": ["id","subject","from","receivedAt","size","threadId"]
                }, "c1"]
            ]
        });
        let body = with_account(&base, &auth, body).await;
        let r = reqwest::Client::new()
            .post(format!("{}/jmap/api", base))
            .header("authorization", auth)
            .json(&body)
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 200);
        let v: serde_json::Value = r.json().await.unwrap();
        let ids = v["methodResponses"][0][1]["ids"].as_array().unwrap();
        assert!(ids.len() >= 3, "expected at least 3 seeded ids, got {}", ids.len());
        let list = v["methodResponses"][1][1]["list"].as_array().unwrap();
        assert_eq!(list.len(), ids.len());
        let subjects: Vec<&str> = list
            .iter()
            .map(|m| m["subject"].as_str().unwrap_or(""))
            .collect();
        assert!(subjects.contains(&"Welcome to Aster"));
        assert!(subjects.contains(&"Receipt #1234"));
    }

    #[tokio::test]
    async fn email_query_then_get_returns_plain_text_previews_over_http() {
        let (base, auth, db, _dir) = start_server_with_db().await;
        let html = format!(
            "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><style>{}</style></head><body><h1>Example notification</h1><p>Your build &amp; deploy finished.</p><script>track()</script></body></html>",
            ".row { margin: 0; }\n".repeat(200)
        );
        db.upsert_cached_message(
            "h1",
            "Inbox",
            Some("Example notification"),
            Some("alice@example.com"),
            Some("tester@aster.test"),
            Some("2026-05-21T10:00:00Z"),
            html.len() as i64,
            Some(&html),
            Some("{\"is_html\":true,\"message_id\":\"h1@test\"}"),
        )
        .unwrap();
        db.upsert_cached_message(
            "t1",
            "Inbox",
            Some("Plain note"),
            Some("alice@example.com"),
            Some("tester@aster.test"),
            Some("2026-05-20T10:00:00Z"),
            12,
            Some("Plain  body"),
            Some("{\"is_html\":false,\"message_id\":\"t1@test\"}"),
        )
        .unwrap();

        let body = json!({
            "using": ["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:mail"],
            "methodCalls": [
                ["Email/query", {"sort": [{"property":"receivedAt","isAscending":false}]}, "c0"],
                ["Email/get", {
                    "#ids": {"resultOf":"c0","name":"Email/query","path":"/ids"},
                    "properties": ["subject","preview"]
                }, "c1"]
            ]
        });
        let body = with_account(&base, &auth, body).await;
        let r = reqwest::Client::new()
            .post(format!("{}/jmap/api", base))
            .header("authorization", auth)
            .json(&body)
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 200);
        let v: serde_json::Value = r.json().await.unwrap();
        let list = v["methodResponses"][1][1]["list"].as_array().unwrap();
        let preview_of = |subject: &str| {
            list.iter()
                .find(|m| m["subject"] == subject)
                .and_then(|m| m["preview"].as_str())
                .unwrap()
                .to_string()
        };
        assert_eq!(
            preview_of("Example notification"),
            "Example notification Your build & deploy finished."
        );
        assert_eq!(preview_of("Plain note"), "Plain body");
    }

    #[tokio::test]
    async fn search_snippet_marks_term() {
        let (base, auth, db, _dir) = start_server_with_db().await;
        seed_message(&db, "s1", "Inbox", "Quarterly report", "The numbers look great this quarter");

        let body = json!({
            "using": ["urn:ietf:params:jmap:core","urn:ietf:params:jmap:mail"],
            "methodCalls": [["SearchSnippet/get", {
                "emailIds": ["s1"],
                "filter": {"text": "numbers"}
            }, "c0"]]
        });
        let body = with_account(&base, &auth, body).await;
        let r = reqwest::Client::new()
            .post(format!("{}/jmap/api", base))
            .header("authorization", auth)
            .json(&body)
            .send()
            .await
            .unwrap();
        let v: serde_json::Value = r.json().await.unwrap();
        let list = v["methodResponses"][0][1]["list"].as_array().unwrap();
        assert_eq!(list.len(), 1);
        let preview = list[0]["preview"].as_str().unwrap_or("");
        assert!(preview.contains("<mark>numbers</mark>"), "preview={}", preview);
    }

    #[tokio::test]
    async fn blob_upload_download_roundtrip_and_dedup() {
        let (base, auth, _db, _dir) = start_server_with_db().await;
        let client = reqwest::Client::new();
        let payload = b"hello blob world";

        let sess: serde_json::Value = client
            .get(format!("{}/jmap/session", base))
            .header("authorization", auth.clone())
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let acct = sess["primaryAccounts"]["urn:ietf:params:jmap:mail"]
            .as_str()
            .unwrap()
            .to_string();
        let r1 = client
            .post(format!("{}/jmap/upload/{}", base, acct))
            .header("authorization", auth.clone())
            .header("content-type", "application/octet-stream")
            .body(payload.to_vec())
            .send()
            .await
            .unwrap();
        assert_eq!(r1.status(), 200);
        let v1: serde_json::Value = r1.json().await.unwrap();
        let blob_id = v1["blobId"].as_str().unwrap().to_string();
        assert!(!blob_id.is_empty());
        assert_eq!(v1["size"].as_u64().unwrap(), payload.len() as u64);

        let r_dup = client
            .post(format!("{}/jmap/upload/{}", base, acct))
            .header("authorization", auth.clone())
            .header("content-type", "text/different")
            .body(payload.to_vec())
            .send()
            .await
            .unwrap();
        let vd: serde_json::Value = r_dup.json().await.unwrap();
        assert_eq!(vd["blobId"].as_str().unwrap(), blob_id);
        assert_eq!(
            vd["type"].as_str().unwrap(),
            "application/octet-stream",
            "dedup must NOT overwrite content-type"
        );

        let r_dl = client
            .get(format!(
                "{}/jmap/download/{}/{}/anything.bin",
                base, acct, blob_id
            ))
            .header("authorization", auth.clone())
            .send()
            .await
            .unwrap();
        assert_eq!(r_dl.status(), 200);
        let bytes = r_dl.bytes().await.unwrap();
        assert_eq!(&bytes[..], payload);

        let template = sess["downloadUrl"].as_str().unwrap();
        let url = template
            .replace("{accountId}", &acct)
            .replace("{blobId}", &blob_id)
            .replace("{name}", "notes.txt")
            .replace("{type}", "text%2Fplain");
        let url = format!("{}{}", base, &url[url.find("/jmap/").unwrap()..]);
        let r_typed = client
            .get(url)
            .header("authorization", auth.clone())
            .send()
            .await
            .unwrap();
        assert_eq!(r_typed.status(), 200);
        assert_eq!(r_typed.headers()["content-type"], "text/plain");
        assert_eq!(&r_typed.bytes().await.unwrap()[..], payload);

        let r_named = client
            .get(format!(
                "{}/jmap/download/{}/{}/r%C3%A9sum%C3%A9.txt",
                base, acct, blob_id
            ))
            .header("authorization", auth)
            .send()
            .await
            .unwrap();
        assert_eq!(r_named.status(), 200);
        let disposition = r_named.headers()["content-disposition"].to_str().unwrap().to_string();
        assert!(
            disposition.contains("filename*=UTF-8''r%C3%A9sum%C3%A9.txt"),
            "{}",
            disposition
        );
        assert_eq!(&r_named.bytes().await.unwrap()[..], payload);
    }

    #[tokio::test]
    async fn blob_upload_to_an_unknown_account_is_a_problem() {
        let (base, auth, _db, _dir) = start_server_with_db().await;
        let r = reqwest::Client::new()
            .post(format!("{}/jmap/upload/nobody", base))
            .header("authorization", auth)
            .body("data")
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 404);
        assert_eq!(r.headers()["content-type"], "application/problem+json");
        let v: serde_json::Value = r.json().await.unwrap();
        assert_eq!(v["status"], 404);
        assert!(v["type"].is_string());
        assert!(v["detail"].is_string());
    }

    #[tokio::test]
    async fn blob_upload_over_the_limit_is_a_limit_problem_naming_the_limit() {
        let (base, auth, _db, _dir) = start_server_with_db().await;
        let account = account_of(&base, &auth).await;
        let r = reqwest::Client::new()
            .post(format!("{}/jmap/upload/{}", base, account))
            .header("authorization", auth)
            .body(vec![0u8; 50_000_001])
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 413);
        assert_eq!(r.headers()["content-type"], "application/problem+json");
        let v: serde_json::Value = r.json().await.unwrap();
        assert_eq!(v["type"], "urn:ietf:params:jmap:error:limit");
        assert_eq!(v["limit"], "maxSizeUpload");
        assert_eq!(v["status"], 413);
    }

    #[tokio::test]
    async fn blob_download_failures_are_problems() {
        let (base, auth, _db, _dir) = start_server_with_db().await;
        let account = account_of(&base, &auth).await;
        for (acct, blob) in [(account.as_str(), "blob-missing"), ("nobody", "blob-missing")] {
            let r = reqwest::Client::new()
                .get(format!("{}/jmap/download/{}/{}/file.bin", base, acct, blob))
                .header("authorization", auth.clone())
                .send()
                .await
                .unwrap();
            assert_eq!(r.status(), 404, "{}", acct);
            assert_eq!(r.headers()["content-type"], "application/problem+json");
            let v: serde_json::Value = r.json().await.unwrap();
            assert_eq!(v["status"], 404);
        }
    }

    #[tokio::test]
    async fn mailbox_get_too_many_ids() {
        let (base, auth, _dir) = start_server().await;
        let many: Vec<String> = (0..600).map(|i| format!("id{}", i)).collect();
        let body = json!({
            "using": ["urn:ietf:params:jmap:core","urn:ietf:params:jmap:mail"],
            "methodCalls": [["Mailbox/get", {"ids": many}, "c0"]]
        });
        let body = with_account(&base, &auth, body).await;
        let r = reqwest::Client::new()
            .post(format!("{}/jmap/api", base))
            .header("authorization", auth)
            .json(&body)
            .send()
            .await
            .unwrap();
        let v: serde_json::Value = r.json().await.unwrap();
        assert_eq!(v["methodResponses"][0][0], "error");
        assert_eq!(v["methodResponses"][0][1]["type"], "requestTooLarge");
    }

    #[tokio::test]
    async fn back_ref_with_wrong_name_rejected() {
        let (base, auth, _dir) = start_server().await;
        let body = json!({
            "using": ["urn:ietf:params:jmap:core","urn:ietf:params:jmap:mail"],
            "methodCalls": [
                ["Mailbox/query", {}, "c0"],
                ["Email/get", {
                    "#ids": {"resultOf":"c0","name":"Email/query","path":"/ids"}
                }, "c1"]
            ]
        });
        let r = reqwest::Client::new()
            .post(format!("{}/jmap/api", base))
            .header("authorization", auth)
            .json(&body)
            .send()
            .await
            .unwrap();
        let v: serde_json::Value = r.json().await.unwrap();
        assert_eq!(v["methodResponses"][1][0], "error");
    }

    #[tokio::test]
    async fn evil_host_header_rejected() {
        let (base, auth, _dir) = start_server().await;
        let r = reqwest::Client::new()
            .get(format!("{}/jmap/session", base))
            .header("authorization", auth)
            .header("host", "attacker.example")
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 403);
    }

    #[tokio::test]
    async fn fts_text_filter_returns_only_matches() {
        let (base, auth, db, _dir) = start_server_with_db().await;
        seed_message(&db, "f1", "Inbox", "Quarterly report Q1", "Revenue numbers look good");
        seed_message(&db, "f2", "Inbox", "Lunch tomorrow?", "Want to grab tacos?");
        seed_message(&db, "f3", "Inbox", "Invoice 9001", "Payment due for revenue services");

        let body = json!({
            "using": ["urn:ietf:params:jmap:core","urn:ietf:params:jmap:mail"],
            "methodCalls": [["Email/query", {"filter": {"text": "revenue"}}, "c0"]]
        });
        let body = with_account(&base, &auth, body).await;
        let r = reqwest::Client::new()
            .post(format!("{}/jmap/api", base))
            .header("authorization", auth)
            .json(&body)
            .send()
            .await
            .unwrap();
        let v: serde_json::Value = r.json().await.unwrap();
        let ids: Vec<String> = v["methodResponses"][0][1]["ids"]
            .as_array()
            .unwrap()
            .iter()
            .map(|x| x.as_str().unwrap().to_string())
            .collect();
        assert!(ids.contains(&"f1".to_string()));
        assert!(ids.contains(&"f3".to_string()));
        assert!(!ids.contains(&"f2".to_string()), "tacos should not match revenue");
    }

    #[tokio::test]
    async fn fts_subject_field_scoped() {
        let (base, auth, db, _dir) = start_server_with_db().await;
        seed_message(&db, "s1", "Inbox", "kangaroo notice", "nothing here");
        seed_message(&db, "s2", "Inbox", "boring header", "but the body says kangaroo");

        let body = json!({
            "using": ["urn:ietf:params:jmap:core","urn:ietf:params:jmap:mail"],
            "methodCalls": [["Email/query", {"filter": {"subject": "kangaroo"}}, "c0"]]
        });
        let body = with_account(&base, &auth, body).await;
        let r = reqwest::Client::new()
            .post(format!("{}/jmap/api", base))
            .header("authorization", auth)
            .json(&body)
            .send()
            .await
            .unwrap();
        let v: serde_json::Value = r.json().await.unwrap();
        let ids: Vec<String> = v["methodResponses"][0][1]["ids"]
            .as_array()
            .unwrap()
            .iter()
            .map(|x| x.as_str().unwrap().to_string())
            .collect();
        assert!(ids.contains(&"s1".to_string()));
        assert!(!ids.contains(&"s2".to_string()), "subject filter must not match body");
    }

    #[tokio::test]
    async fn fts_injection_safe() {
        let (base, auth, db, _dir) = start_server_with_db().await;
        seed_message(&db, "i1", "Inbox", "harmless", "harmless body");

        for evil in ["\"; DROP TABLE message_cache; --", "(((((", "subject:OR body:", ""] {
            let body = json!({
                "using": ["urn:ietf:params:jmap:core","urn:ietf:params:jmap:mail"],
                "methodCalls": [["Email/query", {"filter": {"text": evil}}, "c0"]]
            });
            let body = with_account(&base, &auth, body).await;
            let r = reqwest::Client::new()
                .post(format!("{}/jmap/api", base))
                .header("authorization", auth.clone())
                .json(&body)
                .send()
                .await
                .unwrap();
            assert_eq!(r.status(), 200, "evil={}", evil);
            let v: serde_json::Value = r.json().await.unwrap();
            assert_eq!(v["methodResponses"][0][0], "Email/query", "evil={}", evil);
        }
        let body = with_account(
            &base,
            &auth,
            json!({
                "using": ["urn:ietf:params:jmap:core","urn:ietf:params:jmap:mail"],
                "methodCalls": [["Mailbox/get", {}, "c0"]]
            }),
        )
        .await;
        let r = reqwest::Client::new()
            .post(format!("{}/jmap/api", base))
            .header("authorization", auth)
            .json(&body)
            .send()
            .await
            .unwrap();
        let v: serde_json::Value = r.json().await.unwrap();
        assert!(
            !v["methodResponses"][0][1]["list"].as_array().unwrap().is_empty(),
            "mailbox table must still exist after evil queries"
        );
    }

    #[tokio::test]
    async fn fts_snippet_uses_real_highlighting() {
        let (base, auth, db, _dir) = start_server_with_db().await;
        seed_message(
            &db,
            "snip1",
            "Inbox",
            "Project update",
            "The deployment is scheduled for tomorrow morning at nine.",
        );
        let body = json!({
            "using": ["urn:ietf:params:jmap:core","urn:ietf:params:jmap:mail"],
            "methodCalls": [["SearchSnippet/get", {
                "emailIds": ["snip1"],
                "filter": {"text": "deployment"}
            }, "c0"]]
        });
        let body = with_account(&base, &auth, body).await;
        let r = reqwest::Client::new()
            .post(format!("{}/jmap/api", base))
            .header("authorization", auth)
            .json(&body)
            .send()
            .await
            .unwrap();
        let v: serde_json::Value = r.json().await.unwrap();
        let item = &v["methodResponses"][0][1]["list"][0];
        let preview = item["preview"].as_str().unwrap_or("");
        assert!(
            preview.contains("<mark>deployment</mark>") || preview.contains("<mark>Deployment</mark>"),
            "preview={}",
            preview
        );
    }

    #[tokio::test]
    async fn fts_updates_when_message_updates() {
        let (base, auth, db, _dir) = start_server_with_db().await;
        seed_message(&db, "u1", "Inbox", "old subject", "old body");
        seed_message(&db, "u1", "Inbox", "new shiny subject", "completely different body now");

        let body = json!({
            "using": ["urn:ietf:params:jmap:core","urn:ietf:params:jmap:mail"],
            "methodCalls": [
                ["Email/query", {"filter": {"text": "shiny"}}, "c0"],
                ["Email/query", {"filter": {"text": "old"}}, "c1"]
            ]
        });
        let body = with_account(&base, &auth, body).await;
        let r = reqwest::Client::new()
            .post(format!("{}/jmap/api", base))
            .header("authorization", auth)
            .json(&body)
            .send()
            .await
            .unwrap();
        let v: serde_json::Value = r.json().await.unwrap();
        let shiny_ids = v["methodResponses"][0][1]["ids"].as_array().unwrap();
        let old_ids = v["methodResponses"][1][1]["ids"].as_array().unwrap();
        assert_eq!(shiny_ids.len(), 1);
        assert_eq!(old_ids.len(), 0, "trigger should have purged the stale row");
    }

    #[tokio::test]
    async fn ws_requires_subprotocol() {
        let (base, auth, _dir) = start_server().await;
        let url = format!("{}/jmap/ws", base);
        let r = reqwest::Client::new()
            .get(url)
            .header("authorization", auth)
            .header("connection", "upgrade")
            .header("upgrade", "websocket")
            .header("sec-websocket-version", "13")
            .header("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ==")
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 400);
    }

    #[tokio::test]
    async fn ws_request_response_with_id() {
        use futures_util::{SinkExt, StreamExt};
        use tokio_tungstenite::tungstenite::client::IntoClientRequest;

        let (base, auth, _dir) = start_server().await;
        let ws_url = base.replacen("http://", "ws://", 1) + "/jmap/ws";
        let mut req = ws_url.into_client_request().unwrap();
        req.headers_mut()
            .insert("authorization", auth.parse().unwrap());
        req.headers_mut()
            .insert("sec-websocket-protocol", "jmap".parse().unwrap());

        let (mut ws, resp) = tokio_tungstenite::connect_async(req).await.unwrap();
        assert_eq!(
            resp.headers()
                .get("sec-websocket-protocol")
                .and_then(|v| v.to_str().ok()),
            Some("jmap")
        );

        let msg = json!({
            "@type": "Request",
            "id": "req-7",
            "using": ["urn:ietf:params:jmap:core","urn:ietf:params:jmap:mail"],
            "methodCalls": [["Mailbox/get", {"accountId": account_of(&base, &auth).await}, "c0"]]
        });
        ws.send(tokio_tungstenite::tungstenite::Message::Text(msg.to_string()))
            .await
            .unwrap();
        let reply = ws.next().await.unwrap().unwrap();
        let text = reply.into_text().unwrap();
        let v: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(v["@type"], "Response");
        assert_eq!(v["requestId"], "req-7");
        assert_eq!(v["methodResponses"][0][0], "Mailbox/get");
    }

    async fn ws_connect(base: &str, auth: &str) -> tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>> {
        use tokio_tungstenite::tungstenite::client::IntoClientRequest;
        let ws_url = base.replacen("http://", "ws://", 1) + "/jmap/ws";
        let mut req = ws_url.into_client_request().unwrap();
        req.headers_mut().insert("authorization", auth.parse().unwrap());
        req.headers_mut()
            .insert("sec-websocket-protocol", "jmap".parse().unwrap());
        tokio_tungstenite::connect_async(req).await.unwrap().0
    }

    async fn ws_exchange(
        ws: &mut tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>,
        text: String,
    ) -> serde_json::Value {
        use futures_util::{SinkExt, StreamExt};
        ws.send(tokio_tungstenite::tungstenite::Message::Text(text))
            .await
            .unwrap();
        let reply = ws.next().await.unwrap().unwrap();
        serde_json::from_str(&reply.into_text().unwrap()).unwrap()
    }

    #[tokio::test]
    async fn ws_message_that_is_not_json_is_a_not_json_request_error() {
        let (base, auth, _dir) = start_server().await;
        let mut ws = ws_connect(&base, &auth).await;
        let v = ws_exchange(&mut ws, "The quick brown fox".to_string()).await;
        assert_eq!(v["@type"], "RequestError");
        assert_eq!(v["type"], "urn:ietf:params:jmap:error:notJSON");
        assert_eq!(v["status"], 400);
        assert!(v["requestId"].is_null());
        assert!(v.as_object().unwrap().contains_key("requestId"));
    }

    #[tokio::test]
    async fn ws_request_errors_carry_the_request_id() {
        let (base, auth, _dir) = start_server().await;
        let mut ws = ws_connect(&base, &auth).await;
        let calls: Vec<serde_json::Value> = (0..33)
            .map(|i| json!(["Mailbox/get", {"accountId": "x"}, format!("c{}", i)]))
            .collect();
        let cases = [
            (
                json!({"@type": "Request", "id": "r1", "using": ["urn:example:bogus"], "methodCalls": []}),
                "urn:ietf:params:jmap:error:unknownCapability",
            ),
            (
                json!({"@type": "Request", "id": "r2", "using": ["urn:ietf:params:jmap:core"], "methodCalls": calls}),
                "urn:ietf:params:jmap:error:limit",
            ),
            (
                json!({"@type": "Request", "id": "r3", "using": ["urn:ietf:params:jmap:core"], "methodCalls": [["x"]]}),
                "urn:ietf:params:jmap:error:notRequest",
            ),
            (
                json!({"@type": "Bogus", "id": "r4"}),
                "urn:ietf:params:jmap:error:notRequest",
            ),
        ];
        for (request, kind) in cases {
            let id = request["id"].clone();
            let v = ws_exchange(&mut ws, request.to_string()).await;
            assert_eq!(v["@type"], "RequestError");
            assert_eq!(v["type"], kind);
            assert_eq!(v["status"], 400);
            assert_eq!(v["requestId"], id);
            if kind.ends_with(":limit") {
                assert_eq!(v["limit"], "maxCallsInRequest");
            }
        }
        let v = ws_exchange(
            &mut ws,
            json!({"@type": "Request", "using": ["urn:example:bogus"], "methodCalls": []}).to_string(),
        )
        .await;
        assert!(v["requestId"].is_null());
    }

    #[tokio::test]
    async fn ws_push_enable_emits_initial_state() {
        use futures_util::{SinkExt, StreamExt};
        use tokio_tungstenite::tungstenite::client::IntoClientRequest;

        let (base, auth, _dir) = start_server().await;
        let ws_url = base.replacen("http://", "ws://", 1) + "/jmap/ws";
        let mut req = ws_url.into_client_request().unwrap();
        req.headers_mut()
            .insert("authorization", auth.parse().unwrap());
        req.headers_mut()
            .insert("sec-websocket-protocol", "jmap".parse().unwrap());
        let (mut ws, _) = tokio_tungstenite::connect_async(req).await.unwrap();

        let enable = json!({
            "@type": "WebSocketPushEnable",
            "dataTypes": ["Email","Mailbox"]
        });
        ws.send(tokio_tungstenite::tungstenite::Message::Text(enable.to_string()))
            .await
            .unwrap();
        let reply = ws.next().await.unwrap().unwrap();
        let text = reply.into_text().unwrap();
        let v: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(v["@type"], "StateChange");
        assert!(v["changed"].is_object());
    }

    type PushWs = tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;

    async fn push_ws(base: &str, auth: &str, tx: &broadcast::Sender<StateChange>) -> PushWs {
        use tokio_tungstenite::tungstenite::client::IntoClientRequest;
        let idle = tx.receiver_count();
        let mut req = (base.replacen("http://", "ws://", 1) + "/jmap/ws").into_client_request().unwrap();
        req.headers_mut().insert("authorization", auth.parse().unwrap());
        req.headers_mut().insert("sec-websocket-protocol", "jmap".parse().unwrap());
        let (ws, _) = tokio_tungstenite::connect_async(req).await.unwrap();
        for _ in 0..200 {
            if tx.receiver_count() > idle {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        ws
    }

    async fn push_send(ws: &mut PushWs, msg: serde_json::Value) {
        use futures_util::SinkExt;
        ws.send(tokio_tungstenite::tungstenite::Message::Text(msg.to_string()))
            .await
            .unwrap();
    }

    async fn push_next(ws: &mut PushWs) -> serde_json::Value {
        use futures_util::StreamExt;
        let msg = tokio::time::timeout(Duration::from_secs(5), ws.next())
            .await
            .expect("no message arrived")
            .unwrap()
            .unwrap();
        serde_json::from_str(&msg.into_text().unwrap()).unwrap()
    }

    async fn push_quiet(ws: &mut PushWs) -> bool {
        use futures_util::StreamExt;
        tokio::time::timeout(Duration::from_millis(250), ws.next()).await.is_err()
    }

    fn changed_states(tx: &broadcast::Sender<StateChange>, pairs: &[(&str, &str)]) {
        let changed = pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
        tx.send(StateChange { changed }).unwrap();
    }

    fn only_account(v: &serde_json::Value) -> &serde_json::Value {
        let changed = v["changed"].as_object().expect("changed is not an object");
        assert_eq!(changed.len(), 1);
        changed.values().next().unwrap()
    }

    #[tokio::test]
    async fn ws_does_not_push_until_push_is_enabled() {
        let (base, auth, _dir, tx) = start_server_with_broadcaster().await;
        let mut ws = push_ws(&base, &auth, &tx).await;
        changed_states(&tx, &[("Email", "1")]);
        assert!(push_quiet(&mut ws).await, "a state change was pushed before WebSocketPushEnable");
    }

    #[tokio::test]
    async fn ws_pushes_only_the_enabled_types_with_a_push_state() {
        let (base, auth, _dir, tx) = start_server_with_broadcaster().await;
        let mut ws = push_ws(&base, &auth, &tx).await;
        push_send(&mut ws, json!({"@type": "WebSocketPushEnable", "dataTypes": ["Mailbox"]})).await;
        let first = push_next(&mut ws).await;
        assert_eq!(first["@type"], "StateChange");
        assert_eq!(only_account(&first), &json!({"Mailbox": "0"}));
        assert!(first["pushState"].is_string());

        changed_states(&tx, &[("Email", "1")]);
        assert!(push_quiet(&mut ws).await, "a type that was not enabled was pushed");

        changed_states(&tx, &[("Email", "2"), ("Mailbox", "1")]);
        let pushed = push_next(&mut ws).await;
        assert_eq!(pushed["@type"], "StateChange");
        assert_eq!(only_account(&pushed), &json!({"Mailbox": "1"}));
        assert_ne!(pushed["pushState"], first["pushState"]);
    }

    #[tokio::test]
    async fn ws_null_data_types_pushes_every_type() {
        let (base, auth, _dir, tx) = start_server_with_broadcaster().await;
        let mut ws = push_ws(&base, &auth, &tx).await;
        push_send(&mut ws, json!({"@type": "WebSocketPushEnable", "dataTypes": null})).await;
        let first = push_next(&mut ws).await;
        assert!(only_account(&first).as_object().unwrap().len() >= 3);
        changed_states(&tx, &[("Email", "1"), ("Thread", "1")]);
        let pushed = push_next(&mut ws).await;
        assert_eq!(only_account(&pushed), &json!({"Email": "1", "Thread": "1"}));
    }

    #[tokio::test]
    async fn ws_an_empty_data_type_list_pushes_nothing() {
        let (base, auth, _dir, tx) = start_server_with_broadcaster().await;
        let mut ws = push_ws(&base, &auth, &tx).await;
        push_send(&mut ws, json!({"@type": "WebSocketPushEnable", "dataTypes": []})).await;
        changed_states(&tx, &[("Email", "1")]);
        assert!(push_quiet(&mut ws).await);
    }

    #[tokio::test]
    async fn ws_push_state_tells_the_server_whether_the_client_is_up_to_date() {
        let (base, auth, _dir, tx) = start_server_with_broadcaster().await;
        let mut ws = push_ws(&base, &auth, &tx).await;
        push_send(&mut ws, json!({"@type": "WebSocketPushEnable", "dataTypes": null})).await;
        let first = push_next(&mut ws).await;
        let state = first["pushState"].clone();

        push_send(&mut ws, json!({"@type": "WebSocketPushEnable", "dataTypes": null, "pushState": state})).await;
        assert!(push_quiet(&mut ws).await, "an up to date client was sent the state again");

        push_send(&mut ws, json!({"@type": "WebSocketPushEnable", "dataTypes": null, "pushState": "stale"})).await;
        let again = push_next(&mut ws).await;
        assert_eq!(again["@type"], "StateChange");
        assert_eq!(again["pushState"], first["pushState"]);
    }

    #[tokio::test]
    async fn ws_push_disable_stops_the_pushes() {
        let (base, auth, _dir, tx) = start_server_with_broadcaster().await;
        let mut ws = push_ws(&base, &auth, &tx).await;
        push_send(&mut ws, json!({"@type": "WebSocketPushEnable", "dataTypes": null})).await;
        let _ = push_next(&mut ws).await;
        push_send(&mut ws, json!({"@type": "WebSocketPushDisable"})).await;
        tokio::time::sleep(Duration::from_millis(100)).await;
        changed_states(&tx, &[("Email", "1")]);
        assert!(push_quiet(&mut ws).await, "a state change was pushed after WebSocketPushDisable");
    }

    #[tokio::test]
    async fn deleting_an_app_password_ends_its_live_connections() {
        use futures_util::StreamExt;
        let (base, auth, _dir, passwords, pw_id) = start_server_with_passwords().await;
        let other = passwords.store("other", "bcde-fghj-kmnp-qrst").unwrap();
        let mut ws = ws_connect(&base, &auth).await;
        let mut events = reqwest::Client::new()
            .get(format!("{}/jmap/eventsource?types=*&closeafter=no&ping=0", base))
            .header("authorization", &auth)
            .send()
            .await
            .unwrap();

        passwords.delete(&other).unwrap();
        assert!(tokio::time::timeout(Duration::from_millis(300), ws.next()).await.is_err());

        passwords.delete(&pw_id).unwrap();
        let ended = tokio::time::timeout(Duration::from_secs(5), async {
            while let Some(Ok(_)) = ws.next().await {}
        });
        assert!(ended.await.is_ok(), "the socket outlived its app password");
        let ended = tokio::time::timeout(Duration::from_secs(5), async {
            while let Ok(Some(_)) = events.chunk().await {}
        });
        assert!(ended.await.is_ok(), "the event stream outlived its app password");
    }

    #[tokio::test]
    async fn eventsource_answers_with_an_event_stream() {
        let (base, auth, _dir) = start_server().await;
        let resp = reqwest::Client::new()
            .get(format!("{}/jmap/eventsource?types=*&closeafter=no&ping=0", base))
            .header("authorization", auth)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 200);
        assert_eq!(resp.headers()["content-type"], "text/event-stream");
        assert_eq!(resp.headers()["cache-control"], "no-cache");
    }

    #[tokio::test]
    async fn eventsource_closeafter_state_ends_after_one_state_event() {
        let (base, auth, _dir) = start_server().await;
        let body = reqwest::Client::new()
            .get(format!("{}/jmap/eventsource?types=Email&closeafter=state&ping=0", base))
            .header("authorization", auth)
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert_eq!(body.matches("event: state").count(), 1, "{body}");
        assert!(body.contains("StateChange"), "{body}");
        assert!(!body.contains("Mailbox"), "{body}");
    }

    #[tokio::test]
    async fn eventsource_states_are_the_ones_the_get_methods_return() {
        let (base, auth, _dir) = start_server().await;
        let resp = reqwest::Client::new()
            .get(format!("{}/jmap/eventsource?types=*&closeafter=state&ping=0", base))
            .header("authorization", &auth)
            .send()
            .await
            .unwrap();
        let body = resp.text().await.unwrap();
        let data = body.lines().find_map(|l| l.strip_prefix("data:")).expect("no data line");
        let pushed: serde_json::Value = serde_json::from_str(data.trim()).unwrap();
        let account = pushed["changed"].as_object().unwrap().keys().next().unwrap().clone();

        let api: serde_json::Value = reqwest::Client::new()
            .post(format!("{}/jmap/api", base))
            .header("authorization", &auth)
            .json(&json!({
                "using": ["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:mail"],
                "methodCalls": [
                    ["Email/get", {"accountId": account, "ids": []}, "e"],
                    ["Mailbox/get", {"accountId": account, "ids": []}, "m"],
                    ["Thread/get", {"accountId": account, "ids": []}, "t"]
                ]
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let states = &pushed["changed"][&account];
        assert_eq!(states["Email"], api["methodResponses"][0][1]["state"]);
        assert_eq!(states["Mailbox"], api["methodResponses"][1][1]["state"]);
        assert_eq!(states["Thread"], api["methodResponses"][2][1]["state"]);
    }

    #[tokio::test]
    async fn ws_close_releases_the_push_subscription() {
        use tokio_tungstenite::tungstenite::client::IntoClientRequest;

        let (base, auth, _dir, tx) = start_server_with_broadcaster().await;
        let idle = tx.receiver_count();
        let ws_url = base.replacen("http://", "ws://", 1) + "/jmap/ws";
        let mut req = ws_url.into_client_request().unwrap();
        req.headers_mut()
            .insert("authorization", auth.parse().unwrap());
        req.headers_mut()
            .insert("sec-websocket-protocol", "jmap".parse().unwrap());
        let (mut ws, _) = tokio_tungstenite::connect_async(req).await.unwrap();

        let mut subscribed = false;
        for _ in 0..200 {
            if tx.receiver_count() > idle {
                subscribed = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(subscribed, "the socket never subscribed to state changes");

        ws.close(None).await.unwrap();
        drop(ws);
        let mut released = false;
        for _ in 0..300 {
            if tx.receiver_count() == idle {
                released = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(released, "a closed socket kept {} subscriptions", tx.receiver_count() - idle);
    }

    #[tokio::test]
    async fn closing_connections_ends_an_open_websocket() {
        use futures_util::{SinkExt, StreamExt};
        use tokio_tungstenite::tungstenite::client::IntoClientRequest;
        use tokio_tungstenite::tungstenite::Message;

        let (trigger, shutdown) = crate::shutdown::channel();
        let (base, auth, _dir, _passwords, _id, tx, task) = start_server_scoped(shutdown).await;
        let idle = tx.receiver_count();
        let ws_url = base.replacen("http://", "ws://", 1) + "/jmap/ws";
        let mut req = ws_url.into_client_request().unwrap();
        req.headers_mut()
            .insert("authorization", auth.parse().unwrap());
        req.headers_mut()
            .insert("sec-websocket-protocol", "jmap".parse().unwrap());
        let (mut ws, _) = tokio_tungstenite::connect_async(req).await.unwrap();

        let enable = json!({
            "@type": "WebSocketPushEnable",
            "dataTypes": ["Email","Mailbox"]
        });
        ws.send(Message::Text(enable.to_string())).await.unwrap();
        let first = ws.next().await.unwrap().unwrap().into_text().unwrap();
        let v: serde_json::Value = serde_json::from_str(&first).unwrap();
        assert_eq!(v["@type"], "StateChange");

        let quiet = tokio::time::timeout(Duration::from_millis(200), ws.next()).await;
        assert!(quiet.is_err(), "the socket closed before the bridge stopped");

        trigger.close_connections();
        task.abort();

        let ended = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                match ws.next().await {
                    None | Some(Err(_)) | Some(Ok(Message::Close(_))) => break,
                    Some(Ok(_)) => continue,
                }
            }
        })
        .await;
        assert!(ended.is_ok(), "an open WebSocket stayed open after connections were closed");

        let request = json!({
            "@type": "Request",
            "id": "late",
            "using": ["urn:ietf:params:jmap:core","urn:ietf:params:jmap:mail"],
            "methodCalls": [["Mailbox/get", {}, "c0"]]
        });
        let _ = ws.send(Message::Text(request.to_string())).await;
        let late = tokio::time::timeout(Duration::from_secs(2), ws.next()).await;
        assert!(
            !matches!(late, Ok(Some(Ok(Message::Text(_))))),
            "the closed socket still answered a request"
        );

        let mut released = false;
        for _ in 0..300 {
            if tx.receiver_count() == idle {
                released = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(released, "the closed socket kept its state subscription");
    }

    #[tokio::test]
    async fn sign_out_waits_for_an_open_websocket_to_finish() {
        use futures_util::{SinkExt, StreamExt};
        use tokio_tungstenite::tungstenite::client::IntoClientRequest;
        use tokio_tungstenite::tungstenite::Message;

        let (trigger, shutdown) = crate::shutdown::channel();
        let (base, auth, _dir, _passwords, _id, tx, task) = start_server_scoped(shutdown).await;
        let idle = tx.receiver_count();
        let ws_url = base.replacen("http://", "ws://", 1) + "/jmap/ws";
        let mut req = ws_url.into_client_request().unwrap();
        req.headers_mut().insert("authorization", auth.parse().unwrap());
        req.headers_mut().insert("sec-websocket-protocol", "jmap".parse().unwrap());
        let (mut ws, _) = tokio_tungstenite::connect_async(req).await.unwrap();
        let enable = json!({"@type": "WebSocketPushEnable", "dataTypes": ["Email","Mailbox"]});
        ws.send(Message::Text(enable.to_string())).await.unwrap();
        let _ = ws.next().await.unwrap().unwrap();
        assert!(tx.receiver_count() > idle);

        tokio::time::timeout(Duration::from_secs(5), trigger.close_and_wait())
            .await
            .expect("sign-out never finished waiting for the WebSocket");
        assert_eq!(tx.receiver_count(), idle, "the WebSocket was still running when sign-out finished waiting");
        task.abort();
    }

    #[tokio::test]
    async fn closing_connections_ends_an_open_event_stream() {
        let (trigger, shutdown) = crate::shutdown::channel();
        let (base, auth, _dir, _passwords, _id, tx, task) = start_server_scoped(shutdown).await;
        let idle = tx.receiver_count();

        let mut resp = reqwest::Client::new()
            .get(format!("{}/jmap/eventsource?types=*&closeafter=no&ping=300", base))
            .header("authorization", &auth)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 200);
        let first = resp.chunk().await.unwrap().expect("no initial state event");
        assert!(String::from_utf8_lossy(&first).contains("StateChange"));

        let quiet = tokio::time::timeout(Duration::from_millis(200), resp.chunk()).await;
        assert!(quiet.is_err(), "the stream closed before the bridge stopped");

        trigger.close_connections();
        task.abort();

        let ended = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                match resp.chunk().await {
                    Ok(Some(_)) => continue,
                    Ok(None) | Err(_) => break,
                }
            }
        })
        .await;
        assert!(ended.is_ok(), "an open event stream stayed open after connections were closed");

        let mut released = false;
        for _ in 0..300 {
            if tx.receiver_count() == idle {
                released = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(released, "the closed stream kept its state subscription");
    }

    #[tokio::test]
    async fn closing_connections_drops_an_idle_keep_alive_connection() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let (trigger, shutdown) = crate::shutdown::channel();
        let (base, auth, _dir, _passwords, _id, _tx, task) = start_server_scoped(shutdown).await;
        let host = base.trim_start_matches("http://").to_string();

        let mut stream = tokio::net::TcpStream::connect(&host).await.unwrap();
        let request = format!(
            "GET /jmap/session HTTP/1.1\r\nHost: {}\r\nAuthorization: {}\r\n\r\n",
            host, auth
        );
        stream.write_all(request.as_bytes()).await.unwrap();

        let mut seen = Vec::new();
        let mut chunk = [0u8; 4096];
        loop {
            let wait = if seen.windows(4).any(|w| w == b"\r\n\r\n") {
                Duration::from_millis(500)
            } else {
                Duration::from_secs(20)
            };
            match tokio::time::timeout(wait, stream.read(&mut chunk)).await {
                Ok(Ok(0)) => panic!("the connection closed before the bridge stopped"),
                Ok(Ok(n)) => seen.extend_from_slice(&chunk[..n]),
                Ok(Err(e)) => panic!("read failed before the bridge stopped: {}", e),
                Err(_) => break,
            }
        }
        assert!(
            String::from_utf8_lossy(&seen).starts_with("HTTP/1.1 200"),
            "response was {:?}",
            String::from_utf8_lossy(&seen)
        );

        trigger.close_connections();
        task.abort();

        let mut rest = Vec::new();
        tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut rest))
            .await
            .expect("a keep-alive connection stayed open after connections were closed")
            .ok();

        stream.write_all(request.as_bytes()).await.ok();
        let mut late = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(2), stream.read_to_end(&mut late)).await;
        assert!(late.is_empty(), "the closed connection still answered a request");
    }

    const LIMIT_TEST_PORT: u16 = 41443;

    fn limit_test_peer() -> SocketAddr {
        "127.0.0.1:40000".parse().unwrap()
    }

    #[tokio::test(start_paused = true)]
    async fn a_jmap_client_that_never_sends_is_dropped_before_sign_in() {
        use crate::conn_limit::test_support::{connect, read_until_closed};
        use crate::conn_limit::PRE_AUTH_IDLE_TIMEOUT;
        let (app, _dir) = limit_test_app();
        let started = tokio::time::Instant::now();
        let (mut reader, _writer) = connect(move |io| {
            crate::http_listener::serve_connection(
                io,
                limit_test_peer(),
                app,
                None,
                crate::shutdown::ConnectionShutdown::never(),
            )
        });
        let (out, closed) = read_until_closed(&mut reader, PRE_AUTH_IDLE_TIMEOUT * 2).await;
        assert!(closed, "a silent client kept its connection");
        assert!(out.is_empty(), "{}", out);
        assert!(started.elapsed() >= PRE_AUTH_IDLE_TIMEOUT);
        assert!(started.elapsed() < PRE_AUTH_IDLE_TIMEOUT + Duration::from_secs(2));
    }

    #[tokio::test(start_paused = true)]
    async fn a_jmap_client_that_never_reads_is_dropped_before_sign_in() {
        use crate::conn_limit::test_support::flood_without_reading;
        use crate::conn_limit::PRE_AUTH_IDLE_TIMEOUT;
        let (app, _dir) = limit_test_app();
        let started = tokio::time::Instant::now();
        let (finished, _reader) = flood_without_reading(
            move |io| {
                crate::http_listener::serve_connection(
                    io,
                    limit_test_peer(),
                    app,
                    None,
                    crate::shutdown::ConnectionShutdown::never(),
                )
            },
            REQUEST,
            PRE_AUTH_IDLE_TIMEOUT * 2,
        )
        .await;
        assert!(finished, "a client that never reads kept its connection");
        assert!(started.elapsed() >= PRE_AUTH_IDLE_TIMEOUT);
    }

    const REQUEST: &[u8] = b"GET /jmap/session HTTP/1.1\r\nHost: 127.0.0.1:41443\r\n\r\n";

    fn limit_test_app() -> (Router, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let db = Arc::new(Database::open_with_key(dir.path(), &[7u8; 32]).unwrap());
        let passwords = Arc::new(AppPasswords::new(db.clone()));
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
        let (tx, _rx) = broadcast::channel(8);
        let app = build_app(
            session,
            db,
            Arc::new(ApiClient::new()),
            passwords,
            tx,
            LIMIT_TEST_PORT,
            false,
        );
        (app, dir)
    }

    #[tokio::test]
    async fn a_good_password_marks_the_connection_signed_in() {
        use axum::extract::FromRequestParts;
        let dir = tempfile::tempdir().unwrap();
        let db = Arc::new(Database::open_with_key(dir.path(), &[7u8; 32]).unwrap());
        let passwords = Arc::new(AppPasswords::new(db.clone()));
        passwords.store("test", "abcd-efgh-ijkl-mnop").unwrap();
        let auth = Arc::new(JmapAuth {
            passwords,
            session: Arc::new(RwLock::new(Session {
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
        })),
        });
        let attempt = |password: &str| {
            let clock = crate::conn_limit::PreAuthClock::start();
            let value = format!(
                "Basic {}",
                base64::engine::general_purpose::STANDARD
                    .encode(format!("tester@aster.test:{}", password))
            );
            let request = axum::http::Request::builder()
                .header(header::AUTHORIZATION, value)
                .extension(clock.clone())
                .body(())
                .unwrap();
            (request.into_parts().0, clock)
        };

        let (mut parts, clock) = attempt("wrong-pass-word-here");
        assert!(crate::jmap::auth::AuthedAccount::from_request_parts(&mut parts, &auth)
            .await
            .is_err());
        assert!(!clock.is_signed_in(), "a wrong password must not lift the pre-auth limits");

        let (mut parts, clock) = attempt("abcd-efgh-ijkl-mnop");
        assert!(crate::jmap::auth::AuthedAccount::from_request_parts(&mut parts, &auth)
            .await
            .is_ok());
        assert!(clock.is_signed_in(), "a good password must lift the pre-auth limits");
    }
    async fn spawn_send_backend(delete_fails: bool) -> (String, Arc<tokio::sync::Mutex<Vec<(String, serde_json::Value)>>>) {
        use axum::{extract::Path, routing::{delete, post}, Json, Router};
        let calls: Arc<tokio::sync::Mutex<Vec<(String, serde_json::Value)>>> =
            Arc::new(tokio::sync::Mutex::new(Vec::new()));
        let drafts = calls.clone();
        let removals = calls.clone();
        let sends = calls.clone();
        let app = Router::new()
            .route(
                "/settings/v1/encryption",
                axum::routing::get(|| async { Json(json!({"require_encryption": false})) }),
            )
            .route(
                "/mail/v1/drafts/:id",
                delete(move |Path(id): Path<String>| {
                    let calls = removals.clone();
                    async move {
                        calls.lock().await.push(("delete".to_string(), json!(id)));
                        if delete_fails {
                            (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({"error": "draft store unavailable"})))
                        } else {
                            (StatusCode::OK, Json(json!({"success": true})))
                        }
                    }
                }),
            )
            .route(
                "/mail/v1/drafts",
                post(move |Json(body): Json<serde_json::Value>| {
                    let calls = drafts.clone();
                    async move {
                        calls.lock().await.push(("draft".to_string(), body));
                        Json(json!({"id": "draft-e2e-1", "version": 1, "success": true}))
                    }
                }),
            )
            .route(
                "/bridge/v1/send",
                post(move |Json(body): Json<serde_json::Value>| {
                    let calls = sends.clone();
                    async move {
                        calls.lock().await.push(("send".to_string(), body));
                        Json(json!({"success": true}))
                    }
                }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        (base, calls)
    }

    #[tokio::test]
    async fn an_imported_draft_survives_a_submission_that_only_updates_it() {
        imported_draft_submission(false, false).await;
    }

    #[tokio::test]
    async fn an_imported_draft_is_removed_once_its_submission_files_it_as_sent() {
        imported_draft_submission(true, false).await;
    }

    #[tokio::test]
    async fn a_failed_draft_removal_after_sending_is_reported_without_undoing_the_send() {
        imported_draft_submission(true, true).await;
    }

    async fn imported_draft_submission(files_as_sent: bool, delete_fails: bool) {
        let (backend, calls) = spawn_send_backend(delete_fails).await;
        let (base, auth, _dir, _passwords, _pw, _tx, _task) = start_server_with(
            crate::shutdown::ConnectionShutdown::never(),
            ApiClient::new_with_base_url(&backend),
            Some("identity-key-for-jmap-e2e"),
        )
        .await;
        let http = reqwest::Client::new();
        let call = |body: serde_json::Value| {
            let http = http.clone();
            let base = base.clone();
            let auth = auth.clone();
            async move {
                let r = http
                    .post(format!("{}/jmap/api", base))
                    .header("authorization", auth)
                    .json(&body)
                    .send()
                    .await
                    .unwrap();
                assert_eq!(r.status(), 200);
                r.json::<serde_json::Value>().await.unwrap()
            }
        };
        let using = json!([
            "urn:ietf:params:jmap:core",
            "urn:ietf:params:jmap:mail",
            "urn:ietf:params:jmap:submission"
        ]);

        let sess: serde_json::Value = http
            .get(format!("{}/jmap/session", base))
            .header("authorization", auth.clone())
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let account = sess["primaryAccounts"]["urn:ietf:params:jmap:mail"]
            .as_str()
            .unwrap()
            .to_string();

        let mailboxes = call(json!({"using": using, "methodCalls": [["Mailbox/get", {"accountId": account}, "m"]]})).await;
        let list = mailboxes["methodResponses"][0][1]["list"].as_array().unwrap().clone();
        let role_id = |role: &str| {
            list.iter()
                .find(|m| m["role"] == json!(role))
                .and_then(|m| m["id"].as_str())
                .unwrap()
                .to_string()
        };
        let drafts = role_id("drafts");
        let sent = role_id("sent");

        let message = b"From: tester@aster.test\r\nTo: friend@example.org\r\nSubject: e2e\r\n\r\nhello\r\n";
        let upload: serde_json::Value = http
            .post(format!("{}/jmap/upload/{}", base, account))
            .header("authorization", auth.clone())
            .header("content-type", "message/rfc822")
            .body(message.to_vec())
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let blob_id = upload["blobId"].as_str().unwrap().to_string();

        let on_success_patch = if files_as_sent {
            json!({
                format!("mailboxIds/{}", sent): true,
                format!("mailboxIds/{}", drafts): null,
                "keywords/$draft": null,
            })
        } else {
            json!({"keywords/$seen": true})
        };

        let resp = call(json!({
            "using": using,
            "methodCalls": [
                ["Email/import", {
                    "accountId": account,
                    "emails": {"d": {
                        "blobId": blob_id,
                        "mailboxIds": {drafts.clone(): true},
                        "keywords": {"$draft": true, "$seen": true},
                        "receivedAt": "2026-01-02T03:04:05Z",
                    }},
                }, "i"],
                ["EmailSubmission/set", {
                    "accountId": account,
                    "create": {"s": {
                        "emailId": "#d",
                        "identityId": format!("identity-{}", account),
                        "envelope": {
                            "mailFrom": {"email": "tester@aster.test"},
                            "rcptTo": [{"email": "friend@example.org"}, {"email": "hidden@example.net"}],
                        },
                    }},
                    "onSuccessUpdateEmail": {"#s": on_success_patch},
                }, "s"],
            ],
        }))
        .await;
        let responses = resp["methodResponses"].as_array().unwrap();
        assert_eq!(responses[0][0], json!("Email/import"), "{}", resp);
        let email_id = responses[0][1]["created"]["d"]["id"].as_str().unwrap().to_string();
        assert_eq!(email_id, "draft-e2e-1");
        assert_eq!(responses[1][0], json!("EmailSubmission/set"), "{}", resp);
        assert_eq!(
            responses[1][1]["created"]["s"]["id"],
            json!(format!("submission-{}", email_id)),
            "{}",
            resp
        );
        let made = &responses[1][1]["created"]["s"];
        assert!(made["sendAt"].as_str().is_some_and(|d| d.ends_with('Z')), "{}", resp);
        assert_eq!(made["undoStatus"], json!("final"), "{}", resp);
        assert_eq!(made["envelope"]["rcptTo"].as_array().map(|l| l.len()), Some(2), "{}", resp);
        let kept = call(json!({
            "using": using,
            "methodCalls": [["EmailSubmission/get", {"accountId": account, "ids": [made["id"]]}, "g"]],
        }))
        .await;
        assert_eq!(kept["methodResponses"][0][1]["list"][0]["emailId"], json!(email_id), "{}", kept);
        assert_eq!(responses.len(), 3, "{}", resp);
        assert_eq!(responses[2][0], json!("Email/set"));
        assert_eq!(responses[2][2], json!("s"));
        assert!(responses[2][1]["notUpdated"].as_object().map(|m| m.is_empty()).unwrap_or(true), "{}", resp);
        if files_as_sent && delete_fails {
            assert_eq!(responses[2][1]["destroyed"], json!([]), "{}", resp);
            assert_eq!(responses[2][1]["notDestroyed"][&email_id]["type"], json!("serverFail"), "{}", resp);
        } else if files_as_sent {
            assert_eq!(responses[2][1]["destroyed"], json!([email_id]), "{}", resp);
        } else {
            assert_eq!(responses[2][1]["destroyed"], json!([]), "{}", resp);
            assert!(responses[2][1]["updated"].as_object().is_some_and(|m| m.contains_key(&email_id)), "{}", resp);
        }

        let recorded = calls.lock().await.clone();
        let removed: Vec<&serde_json::Value> = recorded
            .iter()
            .filter(|(kind, _)| kind == "delete")
            .map(|(_, id)| id)
            .collect();
        if files_as_sent {
            assert_eq!(removed, vec![&json!(email_id)], "the sent draft is deleted on the server");
        } else {
            assert!(removed.is_empty());
        }
        let sent_bodies: Vec<serde_json::Value> = recorded
            .iter()
            .filter(|(kind, _)| kind == "send")
            .map(|(_, body)| body.clone())
            .collect();
        assert_eq!(sent_bodies.len(), 1);
        let to = sent_bodies[0]["to"].to_string();
        assert!(to.contains("friend@example.org"), "{}", to);
        assert!(!to.contains("hidden@example.net"), "{}", to);
        assert!(sent_bodies[0].get("cc").map(|c| !c.to_string().contains("hidden@example.net")).unwrap_or(true));

        let got = call(json!({
            "using": using,
            "methodCalls": [["Email/get", {
                "accountId": account,
                "ids": [email_id],
                "properties": ["mailboxIds", "keywords", "receivedAt"],
            }, "g"]],
        }))
        .await;
        if files_as_sent && !delete_fails {
            assert_eq!(got["methodResponses"][0][1]["notFound"], json!([email_id]), "{}", got);
            return;
        }
        let email = &got["methodResponses"][0][1]["list"][0];
        assert_eq!(email["mailboxIds"], json!({drafts.clone(): true}), "{}", got);
        assert_eq!(email["keywords"]["$draft"], json!(true), "{}", got);
        assert_eq!(email["keywords"]["$seen"], json!(true), "{}", got);
        let received = chrono::DateTime::parse_from_rfc3339(email["receivedAt"].as_str().unwrap()).unwrap();
        assert_eq!(received.timestamp(), 1767323045, "{}", got);
    }
}
