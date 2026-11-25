//
// Aster Communications Inc.
//
// Copyright (c) 2026 Aster Communications Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later
//
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use axum::extract::{ConnectInfo, FromRequestParts};
use axum::http::{header, request::Parts, StatusCode};
use axum::response::{IntoResponse, Response};
use base64::Engine;
use tokio::sync::RwLock;

use crate::auth::app_passwords::{AppPasswords, VerifyOutcome};
use crate::auth::session::Session;

const AUTH_FAIL_WINDOW: Duration = Duration::from_secs(60);
const AUTH_FAIL_FREE: u32 = 5;
const AUTH_FAIL_STEP_MS: u64 = 200;
const AUTH_FAIL_MAX_STEPS: u32 = 20;
const PEER_FAIL_LIMIT: u32 = 10;
const PEER_TABLE_MAX: usize = 4096;
const BASIC_REALM: &str = r#"Basic realm="Aster Bridge", charset="UTF-8""#;

fn auth_throttle() -> &'static Mutex<(u32, Instant)> {
    static STATE: OnceLock<Mutex<(u32, Instant)>> = OnceLock::new();
    STATE.get_or_init(|| Mutex::new((0, Instant::now())))
}

fn peer_failures() -> &'static Mutex<HashMap<IpAddr, (u32, Instant)>> {
    static STATE: OnceLock<Mutex<HashMap<IpAddr, (u32, Instant)>>> = OnceLock::new();
    STATE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn peer_blocked(peer: IpAddr) -> bool {
    let mut table = peer_failures().lock().unwrap_or_else(|e| e.into_inner());
    match table.get(&peer) {
        Some((_, start)) if start.elapsed() > AUTH_FAIL_WINDOW => {
            table.remove(&peer);
            false
        }
        Some((count, _)) => *count >= PEER_FAIL_LIMIT,
        None => false,
    }
}

fn register_peer_failure(peer: IpAddr) -> u32 {
    let mut table = peer_failures().lock().unwrap_or_else(|e| e.into_inner());
    if table.len() >= PEER_TABLE_MAX && !table.contains_key(&peer) {
        table.retain(|_, (_, start)| start.elapsed() <= AUTH_FAIL_WINDOW);
        if table.len() >= PEER_TABLE_MAX {
            let oldest = table
                .iter()
                .min_by_key(|(_, (_, start))| *start)
                .map(|(ip, _)| *ip);
            if let Some(oldest) = oldest {
                table.remove(&oldest);
            }
        }
    }
    let entry = table.entry(peer).or_insert((0, Instant::now()));
    if entry.1.elapsed() > AUTH_FAIL_WINDOW {
        *entry = (0, Instant::now());
    }
    entry.0 = entry.0.saturating_add(1);
    entry.0
}

fn clear_peer_failures(peer: IpAddr) {
    let mut table = peer_failures().lock().unwrap_or_else(|e| e.into_inner());
    table.remove(&peer);
}

fn basic_credentials(value: &str) -> Option<(String, String)> {
    let (scheme, rest) = value.trim().split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("basic") {
        return None;
    }
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(rest.trim())
        .ok()?;
    let decoded_str = String::from_utf8(decoded).ok()?;
    let (user, pass) = decoded_str.split_once(':')?;
    Some((user.to_string(), pass.to_string()))
}

async fn register_auth_failure() -> u32 {
    let (total, delay) = {
        let mut guard = auth_throttle().lock().unwrap_or_else(|e| e.into_inner());
        let (count, start) = &mut *guard;
        if start.elapsed() > AUTH_FAIL_WINDOW {
            *count = 0;
            *start = Instant::now();
        }
        *count = count.saturating_add(1);
        let delay = if *count > AUTH_FAIL_FREE {
            let steps = (*count - AUTH_FAIL_FREE).min(AUTH_FAIL_MAX_STEPS) as u64;
            Some(Duration::from_millis(AUTH_FAIL_STEP_MS * steps))
        } else {
            None
        };
        (*count, delay)
    };
    if let Some(d) = delay {
        tokio::time::sleep(d).await;
    }
    total
}

fn register_auth_success() {
    let mut guard = auth_throttle().lock().unwrap_or_else(|e| e.into_inner());
    *guard = (0, Instant::now());
}

async fn reject_credentials(peer: Option<IpAddr>) -> Response {
    if let Some(peer) = peer {
        register_peer_failure(peer);
    }
    let failures = register_auth_failure().await;
    tracing::info!(failures, "dav auth failed");
    unauthorized()
}

pub struct AuthedAccount {
    pub email: String,
}

pub struct JmapAuth {
    pub passwords: Arc<AppPasswords>,
    pub session: Arc<RwLock<Session>>,
}

#[axum::async_trait]
impl<S> FromRequestParts<S> for AuthedAccount
where
    S: Send + Sync,
    Arc<JmapAuth>: axum::extract::FromRef<S>,
{
    type Rejection = Response;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let auth_state: Arc<JmapAuth> = axum::extract::FromRef::from_ref(state);
        let peer = parts
            .extensions
            .get::<ConnectInfo<SocketAddr>>()
            .map(|ConnectInfo(addr)| addr.ip());
        if peer.is_some_and(peer_blocked) {
            return Err(too_many_failures());
        }

        let header_value = parts
            .headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .map(|s| s.to_string());

        let Some(value) = header_value else {
            return Err(unauthorized());
        };

        let Some((user, pass)) = basic_credentials(&value) else {
            return Err(unauthorized());
        };

        let (expected_email, user_ok) = {
            let s = auth_state.session.read().await;
            (s.email.clone(), s.accepts_login_name(&user))
        };
        if !user_ok {
            if auth_state.passwords.spend_verify(&pass).await == VerifyOutcome::Busy {
                return Err(busy());
            }
            return Err(reject_credentials(peer).await);
        }

        let password_id = match auth_state.passwords.verify_outcome(&user, &pass).await {
            VerifyOutcome::Matched(id) => id,
            VerifyOutcome::Busy => return Err(busy()),
            VerifyOutcome::NoMatch => return Err(reject_credentials(peer).await),
        };
        if let Some(peer) = peer {
            clear_peer_failures(peer);
        }
        register_auth_success();
        if let Some(clock) = parts.extensions.get::<crate::conn_limit::PreAuthClock>() {
            clock.mark_signed_in();
        }

        let user_agent = parts
            .headers
            .get(header::USER_AGENT)
            .and_then(|v| v.to_str().ok())
            .map(|s| s.to_string());
        auth_state
            .passwords
            .record_use_throttled(&password_id, user_agent.as_deref());

        Ok(AuthedAccount {
            email: expected_email,
        })
    }
}

fn unauthorized() -> Response {
    (
        StatusCode::UNAUTHORIZED,
        [(header::WWW_AUTHENTICATE, BASIC_REALM)],
        "unauthorized",
    )
        .into_response()
}

fn too_many_failures() -> Response {
    (
        StatusCode::TOO_MANY_REQUESTS,
        [(header::RETRY_AFTER, "60")],
        axum::body::Body::empty(),
    )
        .into_response()
}

fn busy() -> Response {
    (
        StatusCode::SERVICE_UNAVAILABLE,
        [(header::RETRY_AFTER, "5")],
        axum::body::Body::empty(),
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn throttle_test_lock() -> &'static std::sync::Mutex<()> {
        static L: OnceLock<std::sync::Mutex<()>> = OnceLock::new();
        L.get_or_init(|| std::sync::Mutex::new(()))
    }

    #[test]
    fn unauthorized_sets_www_authenticate() {
        let resp = unauthorized();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        let hdr = resp.headers().get(header::WWW_AUTHENTICATE).unwrap();
        let hdr = hdr.to_str().unwrap();
        assert!(hdr.contains("Basic realm"));
        assert!(hdr.contains(r#"charset="UTF-8""#));
    }

    #[test]
    fn basic_credential_round_trip() {
        let raw = base64::engine::general_purpose::STANDARD.encode(b"user@x.com:secret-pw");
        let header = format!("Basic {}", raw);
        let (user, pass) = basic_credentials(&header).unwrap();
        assert_eq!(user, "user@x.com");
        assert_eq!(pass, "secret-pw");
    }

    #[test]
    fn basic_scheme_is_matched_without_case() {
        let raw = base64::engine::general_purpose::STANDARD.encode(b"user@x.com:pw:with:colons");
        for scheme in ["basic", "BASIC", "BaSiC"] {
            let (user, pass) = basic_credentials(&format!("{} {}", scheme, raw)).unwrap();
            assert_eq!(user, "user@x.com");
            assert_eq!(pass, "pw:with:colons");
        }
    }

    #[test]
    fn basic_credential_rejects_non_basic_scheme() {
        assert!(basic_credentials("Bearer abc").is_none());
        assert!(basic_credentials("Basicabc").is_none());
    }

    #[test]
    fn basic_credential_rejects_bad_base64() {
        assert!(basic_credentials("Basic !!!notbase64!!!").is_none());
    }

    #[test]
    fn basic_credential_rejects_missing_colon() {
        let raw = base64::engine::general_purpose::STANDARD.encode(b"nocolon");
        assert!(basic_credentials(&format!("Basic {}", raw)).is_none());
    }

    #[test]
    fn email_compare_is_case_insensitive() {
        assert!("User@Aster.Test".eq_ignore_ascii_case("user@aster.test"));
        assert!(!"other@aster.test".eq_ignore_ascii_case("user@aster.test"));
    }

    #[test]
    fn a_peer_is_blocked_after_ten_failures_and_others_are_not() {
        let peer: IpAddr = "10.9.9.9".parse().unwrap();
        let other: IpAddr = "10.9.9.10".parse().unwrap();
        clear_peer_failures(peer);
        clear_peer_failures(other);
        for n in 1..PEER_FAIL_LIMIT {
            assert_eq!(register_peer_failure(peer), n);
            assert!(!peer_blocked(peer));
        }
        assert_eq!(register_peer_failure(peer), PEER_FAIL_LIMIT);
        assert!(peer_blocked(peer));
        assert!(!peer_blocked(other));
        clear_peer_failures(peer);
        assert!(!peer_blocked(peer));
    }

    #[test]
    fn an_old_failure_window_expires() {
        let peer: IpAddr = "10.9.9.11".parse().unwrap();
        let Some(stale) = Instant::now().checked_sub(AUTH_FAIL_WINDOW + Duration::from_secs(1)) else {
            return;
        };
        {
            let mut table = peer_failures().lock().unwrap();
            table.insert(
                peer,
                (PEER_FAIL_LIMIT, stale),
            );
        }
        assert!(!peer_blocked(peer));
        assert_eq!(register_peer_failure(peer), 1);
        clear_peer_failures(peer);
    }

    #[test]
    fn limit_and_busy_responses_carry_retry_after() {
        let limited = too_many_failures();
        assert_eq!(limited.status(), StatusCode::TOO_MANY_REQUESTS);
        assert!(limited.headers().contains_key(header::RETRY_AFTER));
        let busy = busy();
        assert_eq!(busy.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert!(busy.headers().contains_key(header::RETRY_AFTER));
    }

    #[tokio::test]
    async fn throttle_no_delay_under_free_threshold() {
        let _g = throttle_test_lock().lock().unwrap();
        register_auth_success();
        let start = Instant::now();
        for _ in 0..AUTH_FAIL_FREE {
            register_auth_failure().await;
        }
        assert!(start.elapsed() < Duration::from_millis(AUTH_FAIL_STEP_MS));
        register_auth_success();
    }

    #[tokio::test]
    async fn throttle_delays_after_threshold() {
        let _g = throttle_test_lock().lock().unwrap();
        register_auth_success();
        for _ in 0..AUTH_FAIL_FREE {
            register_auth_failure().await;
        }
        let start = Instant::now();
        register_auth_failure().await;
        assert!(start.elapsed() >= Duration::from_millis(AUTH_FAIL_STEP_MS));
        register_auth_success();
    }

    #[tokio::test]
    async fn throttle_success_resets_counter() {
        let _g = throttle_test_lock().lock().unwrap();
        register_auth_success();
        let guard = auth_throttle().lock().unwrap();
        assert_eq!(guard.0, 0);
    }
}
