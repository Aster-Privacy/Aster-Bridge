//
// Aster Communications Inc.
//
// Copyright (c) 2026 Aster Communications Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later
//
use std::collections::HashSet;
use std::sync::Arc;

use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use futures_util::stream::{SplitSink, SplitStream};
use futures_util::{SinkExt, StreamExt};
use serde_json::{json, Value};
use tokio::sync::{mpsc, Mutex};

/// Push is off until the client sends `WebSocketPushEnable` (RFC 8887
/// section 4.3.4). `types` is `None` for "all data types".
#[derive(Default)]
struct PushFilter {
    enabled: bool,
    types: Option<HashSet<String>>,
}

use super::auth::AuthedAccount;
use super::dispatcher::{dispatch_request, DispatchError};
use super::push::{push_state, StateTracker};
use super::server::AppState;
use super::state::snapshot_all_states;

pub async fn ws_upgrade(
    _auth: AuthedAccount,
    State(state): State<AppState>,
    headers: HeaderMap,
    ws: WebSocketUpgrade,
) -> Response {
    if !subprotocol_offered(&headers, "jmap") {
        return (
            StatusCode::BAD_REQUEST,
            "WebSocket subprotocol 'jmap' required (RFC 8887)",
        )
            .into_response();
    }
    let Some(held) = state.shutdown.hold() else {
        return (StatusCode::SERVICE_UNAVAILABLE, "Aster Bridge is stopping. Try again after it restarts.")
            .into_response();
    };
    ws.protocols(["jmap"])
        .max_message_size(MAX_WS_MESSAGE_BYTES)
        .max_frame_size(MAX_WS_MESSAGE_BYTES)
        .on_upgrade(move |socket| async move {
            let _held = held;
            serve(socket, state).await
        })
}

const MAX_WS_MESSAGE_BYTES: usize = 10 * 1024 * 1024;

fn subprotocol_offered(headers: &HeaderMap, want: &str) -> bool {
    headers
        .get("sec-websocket-protocol")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.split(',').any(|p| p.trim().eq_ignore_ascii_case(want)))
        .unwrap_or(false)
}

async fn serve(socket: WebSocket, state: AppState) {
    let (sender, receiver) = socket.split();
    let (out_tx, out_rx) = mpsc::channel::<Message>(64);
    let account_id = state.ctx.account_id().await;
    let push_filter = Arc::new(Mutex::new(PushFilter::default()));

    let shutdown = state.shutdown.clone();
    let mut send_task = shutdown.spawn(send_loop(
        sender,
        out_rx,
        state.clone(),
        account_id.clone(),
        push_filter.clone(),
    ));
    let mut recv_task = shutdown.spawn(recv_loop(receiver, state, account_id, out_tx, push_filter));

    tokio::select! {
        _ = &mut send_task => {
            recv_task.abort();
            let _ = recv_task.await;
        }
        _ = &mut recv_task => {
            send_task.abort();
            let _ = send_task.await;
        }
        _ = shutdown.closed() => {
            send_task.abort();
            recv_task.abort();
            let _ = send_task.await;
            let _ = recv_task.await;
        }
    }
}

async fn send_loop(
    mut sender: SplitSink<WebSocket, Message>,
    mut out_rx: mpsc::Receiver<Message>,
    state: AppState,
    account_id: String,
    push_filter: Arc<Mutex<PushFilter>>,
) {
    use tokio::sync::broadcast::error::RecvError;
    let mut bcast = state.ctx.broadcaster.subscribe();
    let mut tracker = StateTracker::new(snapshot_all_states(&state.ctx.db));
    loop {
        tokio::select! {
            Some(msg) = out_rx.recv() => {
                if sender.send(msg).await.is_err() {
                    return;
                }
            }
            ev = bcast.recv() => {
                let changed = match ev {
                    Ok(ch) => tracker.observe(ch.changed),
                    Err(RecvError::Lagged(_)) => tracker.resync(snapshot_all_states(&state.ctx.db)),
                    Err(RecvError::Closed) => return,
                };
                let decision = {
                    let f = push_filter.lock().await;
                    apply_push_filter(&f, changed)
                };
                let Some(changed) = decision else {
                    continue;
                };
                let payload = json!({
                    "@type": "StateChange",
                    "changed": { account_id.clone(): changed },
                    "pushState": tracker.push_state(),
                });
                if sender
                    .send(Message::Text(payload.to_string()))
                    .await
                    .is_err()
                {
                    return;
                }
            }
            else => return,
        }
    }
}

async fn recv_loop(
    mut receiver: SplitStream<WebSocket>,
    state: AppState,
    account_id: String,
    out_tx: mpsc::Sender<Message>,
    push_filter: Arc<Mutex<PushFilter>>,
) {
    let ctx = state.ctx.clone();

    while let Some(Ok(msg)) = receiver.next().await {
        match msg {
            Message::Text(text) => {
                let Ok(parsed): Result<Value, _> = serde_json::from_str(&text) else {
                    let error = DispatchError::NotJson("the message did not parse as JSON".into());
                    let envelope = request_error(&error, None);
                    let _ = out_tx.send(Message::Text(envelope.to_string())).await;
                    continue;
                };
                let typ = parsed.get("@type").and_then(|v| v.as_str()).unwrap_or("");
                let request_id = parsed
                    .get("id")
                    .and_then(|v| v.as_str())
                    .map(String::from);

                match typ {
                    "Request" | "WebSocketRequest" => {
                        let envelope = match dispatch_request(&ctx, parsed.clone()).await {
                            Ok(mut v) => {
                                if let Some(obj) = v.as_object_mut() {
                                    obj.insert("@type".to_string(), json!("Response"));
                                    if let Some(id) = &request_id {
                                        obj.insert("requestId".to_string(), json!(id));
                                    }
                                }
                                v
                            }
                            Err(e) => request_error(&e, request_id.as_deref()),
                        };
                        if out_tx
                            .send(Message::Text(envelope.to_string()))
                            .await
                            .is_err()
                        {
                            return;
                        }
                    }
                    "WebSocketPushEnable" => {
                        let types: Option<HashSet<String>> =
                            parsed.get("dataTypes").and_then(|v| v.as_array()).map(|a| {
                                a.iter()
                                    .filter_map(|x| x.as_str().map(String::from))
                                    .collect()
                            });
                        {
                            let mut f = push_filter.lock().await;
                            f.enabled = true;
                            f.types = types.clone();
                        }
                        let resume = parsed.get("pushState").and_then(|v| v.as_str());
                        let mut initial = snapshot_all_states(&ctx.db);
                        let current = push_state(&initial);
                        if resume != Some(current.as_str()) {
                            if let Some(types) = &types {
                                initial.retain(|k, _| types.contains(k));
                            }
                            if !initial.is_empty() {
                                let payload = json!({
                                    "@type": "StateChange",
                                    "changed": { account_id.clone(): initial },
                                    "pushState": current,
                                });
                                let _ = out_tx.send(Message::Text(payload.to_string())).await;
                            }
                        }
                    }
                    "WebSocketPushDisable" => {
                        let mut f = push_filter.lock().await;
                        f.enabled = false;
                        f.types = None;
                    }
                    _ => {
                        let error = DispatchError::NotRequest(format!("unknown @type: {}", typ));
                        let envelope = request_error(&error, request_id.as_deref());
                        let _ = out_tx.send(Message::Text(envelope.to_string())).await;
                    }
                }
            }
            Message::Ping(p) => {
                let _ = out_tx.send(Message::Pong(p)).await;
            }
            Message::Close(_) => return,
            _ => {}
        }
    }
}

/// A request-level error as a WebSocket message (RFC 8887 section 4.3.4): the
/// problem details plus `@type` and the client's `requestId`, `null` when the
/// message gave none.
fn request_error(error: &DispatchError, request_id: Option<&str>) -> Value {
    let mut envelope = error.problem();
    envelope["@type"] = json!("RequestError");
    envelope["requestId"] = json!(request_id);
    envelope
}

fn apply_push_filter(
    filter: &PushFilter,
    mut changed: std::collections::HashMap<String, String>,
) -> Option<std::collections::HashMap<String, String>> {
    if !filter.enabled {
        return None;
    }
    if let Some(types) = &filter.types {
        changed.retain(|k, _| types.contains(k));
    }
    if changed.is_empty() {
        None
    } else {
        Some(changed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn changed_email_mailbox() -> HashMap<String, String> {
        let mut m = HashMap::new();
        m.insert("Email".to_string(), "5".to_string());
        m.insert("Mailbox".to_string(), "2".to_string());
        m
    }

    #[test]
    fn push_is_off_until_enabled() {
        let f = PushFilter::default();
        assert!(apply_push_filter(&f, changed_email_mailbox()).is_none());
    }

    #[test]
    fn enabled_with_null_types_passes_everything() {
        let f = PushFilter {
            enabled: true,
            types: None,
        };
        let out = apply_push_filter(&f, changed_email_mailbox()).unwrap();
        assert_eq!(out.len(), 2);
    }

    #[test]
    fn enabled_with_an_empty_type_list_passes_nothing() {
        let f = PushFilter {
            enabled: true,
            types: Some(HashSet::new()),
        };
        assert!(apply_push_filter(&f, changed_email_mailbox()).is_none());
    }

    #[test]
    fn enabled_with_types_retains_only_subscribed() {
        let f = PushFilter {
            enabled: true,
            types: Some(["Email".to_string()].into_iter().collect()),
        };
        let out = apply_push_filter(&f, changed_email_mailbox()).unwrap();
        assert_eq!(out.len(), 1);
        assert!(out.contains_key("Email"));
        assert!(!out.contains_key("Mailbox"));
    }

    #[test]
    fn disabled_drops_all_pushes() {
        let f = PushFilter {
            enabled: false,
            types: None,
        };
        assert!(apply_push_filter(&f, changed_email_mailbox()).is_none());
    }

    #[test]
    fn filter_removing_everything_yields_none() {
        let f = PushFilter {
            enabled: true,
            types: Some(["Thread".to_string()].into_iter().collect()),
        };
        assert!(apply_push_filter(&f, changed_email_mailbox()).is_none());
    }

    #[test]
    fn request_errors_are_problem_details_with_the_websocket_members() {
        let error = DispatchError::Limit {
            name: "maxCallsInRequest",
            detail: "too many".into(),
        };
        let v = request_error(&error, Some("r1"));
        assert_eq!(v["@type"], "RequestError");
        assert_eq!(v["requestId"], "r1");
        assert_eq!(v["type"], "urn:ietf:params:jmap:error:limit");
        assert_eq!(v["limit"], "maxCallsInRequest");
        assert_eq!(v["status"], 400);
    }

    #[test]
    fn a_request_error_without_an_id_has_a_null_request_id() {
        let v = request_error(&DispatchError::NotJson("x".into()), None);
        assert_eq!(v["type"], "urn:ietf:params:jmap:error:notJSON");
        assert!(v.as_object().unwrap().contains_key("requestId"));
        assert!(v["requestId"].is_null());
    }
}
