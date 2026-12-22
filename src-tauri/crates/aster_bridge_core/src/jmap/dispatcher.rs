//
// Aster Communications Inc.
//
// Copyright (c) 2026 Aster Communications Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later
//
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::rejection::BytesRejection;
use axum::extract::State;
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::{json, Value};

use super::auth::AuthedAccount;
use super::methods;
use super::server::AppState;
use super::state::JmapContext;

const ADVERTISED_CAPS: &[&str] = &[
    "urn:ietf:params:jmap:core",
    "urn:ietf:params:jmap:mail",
    "urn:ietf:params:jmap:submission",
    "urn:ietf:params:jmap:websocket",
];

pub const MAX_SIZE_REQUEST: usize = 10_000_000;
pub const MAX_CALLS_IN_REQUEST: usize = 32;

const PROBLEM_JSON: &str = "application/problem+json";

pub fn problem_details(status: StatusCode, kind: &str, detail: &str) -> Value {
    json!({"type": kind, "status": status.as_u16(), "detail": detail})
}

pub fn problem_response(status: StatusCode, body: &Value) -> Response {
    let mut response = (status, body.to_string()).into_response();
    response
        .headers_mut()
        .insert(header::CONTENT_TYPE, HeaderValue::from_static(PROBLEM_JSON));
    response
}

pub fn limit_problem(status: StatusCode, limit: &str, detail: &str) -> Value {
    let mut body = problem_details(status, "urn:ietf:params:jmap:error:limit", detail);
    body["limit"] = json!(limit);
    body
}

pub async fn handle(
    _auth: AuthedAccount,
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Result<Bytes, BytesRejection>,
) -> Response {
    let outcome = async {
        if !is_json_content_type(&headers) {
            return Err(DispatchError::NotJson(
                "the content type must be application/json".into(),
            ));
        }
        let bytes = body.map_err(|rejection| {
            if rejection.status() == StatusCode::PAYLOAD_TOO_LARGE {
                DispatchError::Limit {
                    name: "maxSizeRequest",
                    detail: "the request is larger than the server is willing to process".into(),
                }
            } else {
                DispatchError::NotJson("the request body could not be read".into())
            }
        })?;
        let parsed: Value = serde_json::from_slice(&bytes)
            .map_err(|_| DispatchError::NotJson("the request did not parse as JSON".into()))?;
        dispatch_request(&state.ctx, parsed).await
    }
    .await;
    match outcome {
        Ok(v) => Json(v).into_response(),
        Err(e) => problem_response(StatusCode::BAD_REQUEST, &e.problem()),
    }
}

fn is_json_content_type(headers: &HeaderMap) -> bool {
    let ct = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let base = ct.split(';').next().unwrap_or("").trim();
    base.eq_ignore_ascii_case("application/json")
}

/// A request-level error (RFC 8620 section 3.6.1). Each one is a 400 with a
/// problem-details body.
pub enum DispatchError {
    NotJson(String),
    NotRequest(String),
    Limit { name: &'static str, detail: String },
    UnknownCapability(String),
}

impl DispatchError {
    pub fn problem(&self) -> Value {
        let status = StatusCode::BAD_REQUEST;
        match self {
            DispatchError::NotJson(detail) => {
                problem_details(status, "urn:ietf:params:jmap:error:notJSON", detail)
            }
            DispatchError::NotRequest(detail) => {
                problem_details(status, "urn:ietf:params:jmap:error:notRequest", detail)
            }
            DispatchError::Limit { name, detail } => limit_problem(status, name, detail),
            DispatchError::UnknownCapability(cap) => problem_details(
                status,
                "urn:ietf:params:jmap:error:unknownCapability",
                &format!("unknown capability: {}", cap),
            ),
        }
    }
}

struct Call {
    method: String,
    args: Value,
    call_id: String,
}

fn not_request(detail: impl Into<String>) -> DispatchError {
    DispatchError::NotRequest(detail.into())
}

fn parse_calls(raw: &[Value]) -> Result<Vec<Call>, DispatchError> {
    raw.iter()
        .enumerate()
        .map(|(i, call)| {
            let parts = call
                .as_array()
                .filter(|a| a.len() == 3)
                .ok_or_else(|| not_request(format!("methodCalls[{}] is not a [name, arguments, id] triple", i)))?;
            let method = parts[0]
                .as_str()
                .ok_or_else(|| not_request(format!("methodCalls[{}]: the method name is not a string", i)))?;
            if !parts[1].is_object() {
                return Err(not_request(format!("methodCalls[{}]: the arguments are not an object", i)));
            }
            let call_id = parts[2]
                .as_str()
                .ok_or_else(|| not_request(format!("methodCalls[{}]: the call id is not a string", i)))?;
            Ok(Call {
                method: method.to_string(),
                args: parts[1].clone(),
                call_id: call_id.to_string(),
            })
        })
        .collect()
}

pub async fn dispatch_request(
    ctx: &Arc<JmapContext>,
    body: Value,
) -> Result<Value, DispatchError> {
    if !body.is_object() {
        return Err(not_request("the request is not a JSON object"));
    }
    let using = match body.get("using").and_then(|v| v.as_array()) {
        Some(arr) => arr
            .iter()
            .map(|v| v.as_str().ok_or_else(|| not_request("using must be a list of strings")))
            .collect::<Result<HashSet<_>, _>>()?,
        None => return Err(not_request("missing using")),
    };
    let raw_calls = match body.get("methodCalls").and_then(|v| v.as_array()) {
        Some(arr) => arr,
        None => return Err(not_request("missing methodCalls")),
    };
    match body.get("createdIds") {
        None | Some(Value::Null) | Some(Value::Object(_)) => {}
        Some(_) => return Err(not_request("createdIds must be an object")),
    }
    if raw_calls.len() > MAX_CALLS_IN_REQUEST {
        return Err(DispatchError::Limit {
            name: "maxCallsInRequest",
            detail: format!("a request may hold at most {} method calls", MAX_CALLS_IN_REQUEST),
        });
    }
    let calls = parse_calls(raw_calls)?;
    let advertised: HashSet<&str> = ADVERTISED_CAPS.iter().copied().collect();
    for cap in &using {
        if !advertised.contains(*cap) {
            return Err(DispatchError::UnknownCapability((*cap).to_string()));
        }
    }

    let mut method_responses: Vec<Value> = Vec::with_capacity(calls.len());
    let mut by_call_id: HashMap<String, Value> = HashMap::new();
    let mut by_call_name: HashMap<String, String> = HashMap::new();
    let created_ids_in: HashMap<String, String> = body
        .get("createdIds")
        .and_then(|v| v.as_object())
        .map(|m| {
            m.iter()
                .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_string())))
                .collect()
        })
        .unwrap_or_default();
    let mut created_ids_out: HashMap<String, String> = created_ids_in.clone();

    for Call {
        method,
        mut args,
        call_id,
    } in calls
    {
        if let Err(MethodError { kind, message }) =
            resolve_back_refs_with_names(&mut args, &by_call_id, &by_call_name)
        {
            method_responses.push(json!(["error", {"type": kind, "description": message}, call_id]));
            continue;
        }

        if let Some(required) = required_capability(&method) {
            if !using.contains(required) {
                method_responses.push(json!([
                    "error",
                    {"type": "unknownMethod", "description": format!("capability {} not in 'using'", required)},
                    call_id
                ]));
                continue;
            }
        }

        let submission_args = (method == "EmailSubmission/set").then(|| args.clone());
        let result = dispatch_one(ctx, &method, args, &mut created_ids_out).await;
        let follow_up = match (&result, &submission_args) {
            (Ok(done), Some(sent_args)) => {
                methods::submission::on_success_email_set(ctx, sent_args, done).await
            }
            _ => None,
        };
        let (name, value) = match result {
            Ok(v) => (method.clone(), v),
            Err(MethodError { kind, message }) => (
                "error".to_string(),
                json!({"type": kind, "description": message}),
            ),
        };
        let entry = json!([name.clone(), value.clone(), call_id.clone()]);
        if !call_id.is_empty() {
            by_call_id.insert(call_id.clone(), value);
            by_call_name.insert(call_id.clone(), name);
        }
        method_responses.push(entry);
        match follow_up {
            Some(Ok(email_set)) => method_responses.push(json!(["Email/set", email_set, call_id])),
            Some(Err(MethodError { kind, message })) => method_responses.push(json!([
                "error",
                {"type": kind, "description": message},
                call_id
            ])),
            None => {}
        }
    }

    let session_state = ctx.session_state().await;

    let mut out = json!({
        "methodResponses": method_responses,
        "sessionState": session_state,
    });
    if !created_ids_out.is_empty() {
        out["createdIds"] = json!(created_ids_out);
    }
    Ok(out)
}

#[derive(Debug)]
pub struct MethodError {
    pub kind: String,
    pub message: String,
}

impl MethodError {
    pub fn new(kind: &str, message: impl Into<String>) -> Self {
        Self {
            kind: kind.to_string(),
            message: message.into(),
        }
    }
    pub fn invalid_args(msg: impl Into<String>) -> Self {
        Self::new("invalidArguments", msg)
    }
    pub fn not_supported() -> Self {
        Self::new("notSupported", "method not supported")
    }
}

fn required_capability(method: &str) -> Option<&'static str> {
    let prefix = method.split('/').next().unwrap_or("");
    match prefix {
        "Core" => Some("urn:ietf:params:jmap:core"),
        "Mailbox" | "Email" | "Thread" | "SearchSnippet" => Some("urn:ietf:params:jmap:mail"),
        "EmailSubmission" | "Identity" => Some("urn:ietf:params:jmap:submission"),
        _ => None,
    }
}

/// Every method here takes a required `accountId` argument.
const ACCOUNT_METHODS: &[&str] = &[
    "Mailbox/get",
    "Mailbox/query",
    "Mailbox/changes",
    "Mailbox/set",
    "Email/get",
    "Email/query",
    "Email/queryChanges",
    "Email/changes",
    "Email/set",
    "Email/import",
    "Thread/get",
    "Thread/changes",
    "EmailSubmission/get",
    "EmailSubmission/set",
    "Identity/get",
    "SearchSnippet/get",
];

fn require_account_argument(method: &str, args: &Value) -> Result<(), MethodError> {
    if !ACCOUNT_METHODS.contains(&method) || args.get("accountId").is_some_and(Value::is_string) {
        return Ok(());
    }
    Err(MethodError::invalid_args("accountId is required"))
}

async fn dispatch_one(
    ctx: &Arc<JmapContext>,
    method: &str,
    args: Value,
    created_ids_out: &mut HashMap<String, String>,
) -> Result<Value, MethodError> {
    require_account_argument(method, &args)?;
    match method {
        "Core/echo" => Ok(args),
        "Mailbox/get" => methods::mailbox::get(ctx, args).await,
        "Mailbox/query" => methods::mailbox::query(ctx, args).await,
        "Mailbox/changes" => methods::mailbox::changes(ctx, args).await,
        "Mailbox/set" => methods::mailbox::set(ctx, args, created_ids_out).await,
        "Email/get" => methods::email::get(ctx, args).await,
        "Email/query" => methods::email::query(ctx, args).await,
        "Email/queryChanges" => methods::email::query_changes(ctx, args).await,
        "Email/changes" => methods::email::changes(ctx, args).await,
        "Email/set" => methods::email::set(ctx, args, created_ids_out).await,
        "Email/import" => methods::email_import::import(ctx, args, created_ids_out).await,
        "Thread/get" => methods::thread::get(ctx, args).await,
        "Thread/changes" => methods::thread::changes(ctx, args).await,
        "EmailSubmission/get" => methods::submission::get(ctx, args).await,
        "EmailSubmission/changes" => methods::submission::changes(ctx, args).await,
        "EmailSubmission/query" => methods::submission::query(ctx, args).await,
        "EmailSubmission/queryChanges" => methods::submission::query_changes(ctx, args).await,
        "EmailSubmission/set" => methods::submission::set(ctx, args, created_ids_out).await,
        "Identity/get" => methods::identity::get(ctx, args).await,
        "Identity/changes" => methods::identity::changes(ctx, args).await,
        "Identity/set" => methods::identity::set(ctx, args).await,
        "SearchSnippet/get" => methods::snippet::get(ctx, args).await,
        other => Err(MethodError::new(
            "unknownMethod",
            format!("unknown method: {}", other),
        )),
    }
}

#[cfg(test)]
fn resolve_back_refs(
    args: &mut Value,
    by_call_id: &HashMap<String, Value>,
    _created_ids: &HashMap<String, String>,
) -> Result<(), MethodError> {
    resolve_back_refs_with_names(args, by_call_id, &HashMap::new())
}

fn resolve_back_refs_with_names(
    args: &mut Value,
    by_call_id: &HashMap<String, Value>,
    by_call_name: &HashMap<String, String>,
) -> Result<(), MethodError> {
    let Some(obj) = args.as_object_mut() else {
        return Ok(());
    };
    let keys: Vec<String> = obj
        .keys()
        .filter(|k| k.starts_with('#'))
        .cloned()
        .collect();
    for hash_key in &keys {
        let plain = hash_key.trim_start_matches('#');
        if obj.contains_key(plain) {
            return Err(MethodError::invalid_args(format!(
                "{} is given both as {} and as {}",
                plain, plain, hash_key
            )));
        }
    }
    let bad_ref = |msg: String| MethodError::new("invalidResultReference", msg);
    for hash_key in keys {
        let ref_val = obj.remove(&hash_key).unwrap();
        let result_of = ref_val
            .get("resultOf")
            .and_then(|v| v.as_str())
            .ok_or_else(|| bad_ref(format!("{}: missing resultOf", hash_key)))?
            .to_string();
        let name = ref_val
            .get("name")
            .and_then(|v| v.as_str())
            .ok_or_else(|| bad_ref(format!("{}: missing name", hash_key)))?
            .to_string();
        let path = ref_val
            .get("path")
            .and_then(|v| v.as_str())
            .ok_or_else(|| bad_ref(format!("{}: missing path", hash_key)))?
            .to_string();
        if let Some(expected) = by_call_name.get(&result_of) {
            if expected != &name {
                return Err(bad_ref(format!(
                    "{}: name {} does not match referenced call {}",
                    hash_key, name, expected
                )));
            }
        }
        let prior = by_call_id
            .get(&result_of)
            .ok_or_else(|| bad_ref(format!("{}: no prior call {}", hash_key, result_of)))?;
        let resolved = json_pointer_with_wildcard(prior, &path)
            .ok_or_else(|| bad_ref(format!("{}: pointer {} did not resolve", hash_key, path)))?;
        let real_key = hash_key.trim_start_matches('#').to_string();
        obj.insert(real_key, resolved);
    }
    Ok(())
}

const MAX_POINTER_SEGMENTS: usize = 256;

fn json_pointer_with_wildcard(root: &Value, path: &str) -> Option<Value> {
    let trimmed = path.trim_start_matches('/');
    if trimmed.is_empty() {
        return Some(root.clone());
    }
    let parts: Vec<&str> = trimmed.split('/').collect();
    if parts.len() > MAX_POINTER_SEGMENTS {
        return None;
    }
    if parts.iter().filter(|p| **p == "*").count() > 1 {
        return None;
    }
    eval(root, &parts)
}

fn eval(node: &Value, parts: &[&str]) -> Option<Value> {
    if parts.is_empty() {
        return Some(node.clone());
    }
    let (head, rest) = (parts[0], &parts[1..]);
    let decoded = head.replace("~1", "/").replace("~0", "~");

    if decoded == "*" {
        let arr = node.as_array()?;
        let mut collected = Vec::new();
        for item in arr {
            if let Some(v) = eval(item, rest) {
                match v {
                    Value::Array(inner) => collected.extend(inner),
                    other => collected.push(other),
                }
            }
        }
        return Some(Value::Array(collected));
    }

    if let Some(arr) = node.as_array() {
        let idx: usize = decoded.parse().ok()?;
        return eval(arr.get(idx)?, rest);
    }
    if let Some(obj) = node.as_object() {
        return eval(obj.get(&decoded)?, rest);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn pointer_index() {
        let v = json!({"list":[{"id":"a"},{"id":"b"}]});
        assert_eq!(json_pointer_with_wildcard(&v, "/list/0/id"), Some(json!("a")));
    }

    #[test]
    fn pointer_wildcard() {
        let v = json!({"list":[{"id":"a"},{"id":"b"}]});
        assert_eq!(
            json_pointer_with_wildcard(&v, "/list/*/id"),
            Some(json!(["a", "b"]))
        );
    }

    #[test]
    fn pointer_rejects_multiple_wildcards() {
        let v = json!({"a":[{"b":[{"c":"x"}]}]});
        assert_eq!(json_pointer_with_wildcard(&v, "/a/*/b/*/c"), None);
    }

    #[test]
    fn pointer_rejects_overlong_path() {
        let v = json!({"x": 1});
        let long_path = format!("/{}", vec!["0"; MAX_POINTER_SEGMENTS + 1].join("/"));
        assert_eq!(json_pointer_with_wildcard(&v, &long_path), None);
    }

    fn test_ctx() -> (Arc<JmapContext>, tempfile::TempDir) {
        use crate::auth::session::Session;
        let dir = tempfile::tempdir().unwrap();
        let db = Arc::new(crate::db::Database::open_with_key(dir.path(), &[3u8; 32]).unwrap());
        db.seed_jmap_mailboxes().unwrap();
        let session = Arc::new(tokio::sync::RwLock::new(Session {
            data_kek: None,
            user_id: uuid::Uuid::new_v4(),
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
        let (tx, _rx) = tokio::sync::broadcast::channel(8);
        (JmapContext::new(session, db, client, tx), dir)
    }

    const MAIL: [&str; 2] = ["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:mail"];

    async fn refused(body: Value) -> DispatchError {
        let (ctx, _dir) = test_ctx();
        match dispatch_request(&ctx, body).await {
            Err(e) => e,
            Ok(v) => panic!("the request was accepted: {}", v),
        }
    }

    #[tokio::test]
    async fn a_request_that_is_not_an_object_is_not_a_request() {
        for body in [json!([]), json!("x"), json!(5), json!(null)] {
            let problem = refused(body).await.problem();
            assert_eq!(problem["type"], "urn:ietf:params:jmap:error:notRequest");
            assert_eq!(problem["status"], 400);
        }
    }

    #[tokio::test]
    async fn a_request_missing_its_members_is_not_a_request() {
        for body in [
            json!({"methodCalls": []}),
            json!({"using": MAIL}),
            json!({"using": "urn:ietf:params:jmap:core", "methodCalls": []}),
            json!({"using": [5], "methodCalls": []}),
            json!({"using": MAIL, "methodCalls": {}}),
            json!({"using": MAIL, "methodCalls": [], "createdIds": []}),
        ] {
            let problem = refused(body.clone()).await.problem();
            assert_eq!(problem["type"], "urn:ietf:params:jmap:error:notRequest", "{}", body);
        }
    }

    #[tokio::test]
    async fn a_malformed_method_call_makes_the_whole_request_not_a_request() {
        for call in [
            json!("Mailbox/get"),
            json!(["Mailbox/get", {}]),
            json!(["Mailbox/get", {}, "c0", "extra"]),
            json!([5, {}, "c0"]),
            json!(["Mailbox/get", {}, 0]),
            json!(["Mailbox/get", [], "c0"]),
        ] {
            let body = json!({"using": MAIL, "methodCalls": [["Mailbox/query", {"accountId": "a"}, "ok"], call]});
            let problem = refused(body).await.problem();
            assert_eq!(problem["type"], "urn:ietf:params:jmap:error:notRequest", "{}", call);
            assert_eq!(problem["status"], 400);
        }
    }

    #[tokio::test]
    async fn more_than_the_allowed_calls_is_a_limit_error_naming_the_limit() {
        let calls: Vec<Value> = (0..=MAX_CALLS_IN_REQUEST)
            .map(|i| json!(["Mailbox/get", {}, format!("c{}", i)]))
            .collect();
        let problem = refused(json!({"using": MAIL, "methodCalls": calls})).await.problem();
        assert_eq!(problem["type"], "urn:ietf:params:jmap:error:limit");
        assert_eq!(problem["limit"], "maxCallsInRequest");
        assert_eq!(problem["status"], 400);
        assert!(problem["detail"].is_string());
    }

    #[tokio::test]
    async fn exactly_the_allowed_number_of_calls_is_accepted() {
        let (ctx, _dir) = test_ctx();
        let calls: Vec<Value> = (0..MAX_CALLS_IN_REQUEST)
            .map(|i| json!(["Nope/nope", {}, format!("c{}", i)]))
            .collect();
        let out = dispatch_request(&ctx, json!({"using": MAIL, "methodCalls": calls}))
            .await
            .ok()
            .expect("accepted");
        assert_eq!(out["methodResponses"].as_array().unwrap().len(), MAX_CALLS_IN_REQUEST);
    }

    #[tokio::test]
    async fn an_unknown_capability_is_named_in_the_problem() {
        let problem = refused(json!({"using": ["urn:example:bogus"], "methodCalls": []}))
            .await
            .problem();
        assert_eq!(problem["type"], "urn:ietf:params:jmap:error:unknownCapability");
        assert_eq!(problem["status"], 400);
        assert!(problem["detail"].as_str().unwrap().contains("urn:example:bogus"));
    }

    #[test]
    fn each_request_error_has_its_own_problem_type_and_a_400_status() {
        let cases = [
            (DispatchError::NotJson("x".into()), "urn:ietf:params:jmap:error:notJSON"),
            (DispatchError::NotRequest("x".into()), "urn:ietf:params:jmap:error:notRequest"),
            (
                DispatchError::Limit { name: "maxSizeRequest", detail: "x".into() },
                "urn:ietf:params:jmap:error:limit",
            ),
            (
                DispatchError::UnknownCapability("urn:example:x".into()),
                "urn:ietf:params:jmap:error:unknownCapability",
            ),
        ];
        for (error, kind) in cases {
            let problem = error.problem();
            assert_eq!(problem["type"], kind);
            assert_eq!(problem["status"], 400);
            assert!(problem["detail"].is_string());
            assert_eq!(problem.get("limit").is_some(), kind.ends_with(":limit"));
        }
    }

    #[test]
    fn a_problem_response_is_problem_json() {
        let response = problem_response(
            StatusCode::BAD_REQUEST,
            &problem_details(StatusCode::BAD_REQUEST, "urn:ietf:params:jmap:error:notJSON", "x"),
        );
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(response.headers()[header::CONTENT_TYPE], "application/problem+json");
    }

    #[test]
    fn only_a_json_content_type_is_accepted() {
        let with = |ct: Option<&str>| {
            let mut h = HeaderMap::new();
            if let Some(ct) = ct {
                h.insert(header::CONTENT_TYPE, HeaderValue::from_str(ct).unwrap());
            }
            is_json_content_type(&h)
        };
        assert!(with(Some("application/json")));
        assert!(with(Some("Application/JSON; charset=utf-8")));
        assert!(!with(Some("text/plain")));
        assert!(!with(Some("application/jsonx")));
        assert!(!with(None));
    }

    async fn first_response(ctx: &Arc<JmapContext>, call: Value) -> Value {
        let using: Vec<&str> = ADVERTISED_CAPS.to_vec();
        let body = json!({"using": using, "methodCalls": [call]});
        let out = dispatch_request(ctx, body).await.ok().expect("accepted");
        out["methodResponses"][0].clone()
    }

    #[tokio::test]
    async fn a_call_without_an_account_id_is_invalid_arguments() {
        let (ctx, _dir) = test_ctx();
        for method in ACCOUNT_METHODS {
            let r = first_response(&ctx, json!([method, {}, "c0"])).await;
            assert_eq!(r[0], "error", "{}", method);
            assert_eq!(r[1]["type"], "invalidArguments", "{}", method);
            assert_eq!(r[2], "c0");
        }
        let r = first_response(&ctx, json!(["Mailbox/get", {"accountId": 7}, "c0"])).await;
        assert_eq!(r[1]["type"], "invalidArguments");
    }

    #[tokio::test]
    async fn an_unknown_account_id_stays_account_not_found() {
        let (ctx, _dir) = test_ctx();
        for method in ["Mailbox/get", "Email/query", "Thread/get", "Identity/get"] {
            let r = first_response(&ctx, json!([method, {"accountId": "nobody"}, "c0"])).await;
            assert_eq!(r[1]["type"], "accountNotFound", "{}", method);
        }
    }

    #[tokio::test]
    async fn every_account_method_is_known_to_the_dispatcher() {
        let (ctx, _dir) = test_ctx();
        for method in ACCOUNT_METHODS {
            let r = first_response(&ctx, json!([method, {"accountId": "nobody"}, "c0"])).await;
            assert_ne!(r[1]["type"], "unknownMethod", "{}", method);
        }
    }

    #[tokio::test]
    async fn an_unknown_method_is_unknown_even_without_an_account_id() {
        let (ctx, _dir) = test_ctx();
        let r = first_response(&ctx, json!(["Nope/get", {}, "c0"])).await;
        assert_eq!(r[1]["type"], "unknownMethod");
    }

    #[tokio::test]
    async fn the_account_id_may_come_from_a_back_reference() {
        let (ctx, _dir) = test_ctx();
        let account = ctx.account_id().await;
        let body = json!({"using": MAIL, "methodCalls": [
            ["Mailbox/get", {"accountId": account, "ids": []}, "a"],
            ["Mailbox/get", {"#accountId": {"resultOf": "a", "name": "Mailbox/get", "path": "/accountId"}, "ids": []}, "b"],
        ]});
        let out = dispatch_request(&ctx, body).await.ok().expect("accepted");
        assert_eq!(out["methodResponses"][1][0], "Mailbox/get");
    }

    #[tokio::test]
    async fn an_argument_given_plainly_and_as_a_back_reference_is_invalid_arguments() {
        let (ctx, _dir) = test_ctx();
        let account = ctx.account_id().await;
        let body = json!({"using": MAIL, "methodCalls": [
            ["Mailbox/query", {"accountId": account}, "q"],
            ["Mailbox/get", {
                "accountId": account,
                "ids": ["x"],
                "#ids": {"resultOf": "q", "name": "Mailbox/query", "path": "/ids"},
            }, "g"],
            ["Mailbox/get", {"accountId": account, "ids": null}, "after"],
        ]});
        let out = dispatch_request(&ctx, body).await.ok().expect("accepted");
        let r = &out["methodResponses"][1];
        assert_eq!(r[0], "error");
        assert_eq!(r[1]["type"], "invalidArguments");
        assert_eq!(r[2], "g");
        assert_eq!(out["methodResponses"][2][0], "Mailbox/get");
    }

    #[test]
    fn a_back_reference_naming_an_argument_also_given_plainly_is_refused() {
        let mut args = json!({"ids": ["x"], "#ids": {"resultOf": "0", "name": "Email/query", "path": "/ids"}});
        let mut prior = HashMap::new();
        prior.insert("0".to_string(), json!({"ids": ["y"]}));
        let err = resolve_back_refs(&mut args, &prior, &HashMap::new()).unwrap_err();
        assert_eq!(err.kind, "invalidArguments");
    }

    #[test]
    fn a_broken_back_reference_is_an_invalid_result_reference() {
        let mut args = json!({"#ids": {"resultOf": "9", "name": "Email/query", "path": "/ids"}});
        let err = resolve_back_refs(&mut args, &HashMap::new(), &HashMap::new()).unwrap_err();
        assert_eq!(err.kind, "invalidResultReference");
    }

    #[test]
    fn resolves_hash_ref() {
        let mut args = json!({"#ids": {"resultOf": "0", "name": "Email/query", "path": "/ids"}});
        let mut prior = HashMap::new();
        prior.insert("0".to_string(), json!({"ids": ["x","y","z"]}));
        resolve_back_refs(&mut args, &prior, &HashMap::new()).unwrap();
        assert_eq!(args.get("ids"), Some(&json!(["x","y","z"])));
    }
}
