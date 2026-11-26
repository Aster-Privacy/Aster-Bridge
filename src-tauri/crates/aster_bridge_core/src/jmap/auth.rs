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
use hmac::{Hmac, Mac};
use rand_core::{OsRng, RngCore};
use sha2::Sha256;
use tokio::sync::RwLock;
use zeroize::Zeroizing;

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

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum FailureKey {
    Peer(IpAddr),
    Local([u8; 16]),
}

fn is_local_peer(peer: IpAddr) -> bool {
    match peer {
        IpAddr::V4(v4) => v4.is_loopback(),
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(v6.is_loopback(), |v4| v4.is_loopback()),
    }
}

fn failure_salt() -> &'static Zeroizing<[u8; 32]> {
    static SALT: OnceLock<Zeroizing<[u8; 32]>> = OnceLock::new();
    SALT.get_or_init(|| {
        let mut salt = Zeroizing::new([0u8; 32]);
        OsRng.fill_bytes(&mut salt[..]);
        salt
    })
}

fn credential_tag(user: &str, pass: &str) -> [u8; 16] {
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&failure_salt()[..]).expect("hmac accepts any key length");
    mac.update(&(user.len() as u64).to_be_bytes());
    mac.update(user.to_ascii_lowercase().as_bytes());
    mac.update(pass.as_bytes());
    let digest = mac.finalize().into_bytes();
    let mut tag = [0u8; 16];
    tag.copy_from_slice(&digest[..16]);
    tag
}

fn failure_key(peer: IpAddr, user: &str, pass: &str) -> FailureKey {
    if is_local_peer(peer) {
        FailureKey::Local(credential_tag(user, pass))
    } else {
        FailureKey::Peer(peer)
    }
}

fn peer_failures() -> &'static Mutex<HashMap<FailureKey, (u32, Instant)>> {
    static STATE: OnceLock<Mutex<HashMap<FailureKey, (u32, Instant)>>> = OnceLock::new();
    STATE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn peer_blocked(key: FailureKey) -> bool {
    let mut table = peer_failures().lock().unwrap_or_else(|e| e.into_inner());
    match table.get(&key) {
        Some((_, start)) if start.elapsed() > AUTH_FAIL_WINDOW => {
            table.remove(&key);
            false
        }
        Some((count, _)) => *count >= PEER_FAIL_LIMIT,
        None => false,
    }
}

fn register_peer_failure(key: FailureKey) -> u32 {
    let mut table = peer_failures().lock().unwrap_or_else(|e| e.into_inner());
    if table.len() >= PEER_TABLE_MAX && !table.contains_key(&key) {
        table.retain(|_, (_, start)| start.elapsed() <= AUTH_FAIL_WINDOW);
        if table.len() >= PEER_TABLE_MAX {
            let oldest = table
                .iter()
                .min_by_key(|(_, (_, start))| *start)
                .map(|(key, _)| *key);
            if let Some(oldest) = oldest {
                table.remove(&oldest);
            }
        }
    }
    let entry = table.entry(key).or_insert((0, Instant::now()));
    if entry.1.elapsed() > AUTH_FAIL_WINDOW {
        *entry = (0, Instant::now());
    }
    entry.0 = entry.0.saturating_add(1);
    entry.0
}

fn clear_peer_failures(key: FailureKey) {
    let mut table = peer_failures().lock().unwrap_or_else(|e| e.into_inner());
    table.remove(&key);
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

#[cfg(test)]
fn reset_auth_throttle() {
    let mut guard = auth_throttle().lock().unwrap_or_else(|e| e.into_inner());
    *guard = (0, Instant::now());
}

async fn reject_credentials(key: Option<FailureKey>) -> Response {
    if let Some(key) = key {
        register_peer_failure(key);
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
        if peer.is_some_and(|ip| !is_local_peer(ip) && peer_blocked(FailureKey::Peer(ip))) {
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
        let pass = Zeroizing::new(pass);
        let key = peer.map(|ip| failure_key(ip, &user, &pass));
        if key.is_some_and(|key| matches!(key, FailureKey::Local(_)) && peer_blocked(key)) {
            return Err(too_many_failures());
        }

        let (expected_email, user_ok) = {
            let s = auth_state.session.read().await;
            (s.email.clone(), s.accepts_login_name(&user))
        };
        if !user_ok {
            if auth_state.passwords.spend_verify(&pass).await == VerifyOutcome::Busy {
                return Err(busy());
            }
            return Err(reject_credentials(key).await);
        }

        let password_id = match auth_state.passwords.verify_outcome(&user, &pass).await {
            VerifyOutcome::Matched(id) => id,
            VerifyOutcome::Busy => return Err(busy()),
            VerifyOutcome::NoMatch => return Err(reject_credentials(key).await),
        };
        if let Some(key) = key {
            clear_peer_failures(key);
        }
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
        let _g = throttle_test_lock().lock().unwrap_or_else(|e| e.into_inner());
        let peer = FailureKey::Peer("10.9.9.9".parse().unwrap());
        let other = FailureKey::Peer("10.9.9.10".parse().unwrap());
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
        let _g = throttle_test_lock().lock().unwrap_or_else(|e| e.into_inner());
        let peer = FailureKey::Peer("10.9.9.11".parse().unwrap());
        let Some(stale) = Instant::now().checked_sub(AUTH_FAIL_WINDOW + Duration::from_secs(1)) else {
            return;
        };
        {
            let mut table = peer_failures().lock().unwrap();
            table.insert(peer, (PEER_FAIL_LIMIT, stale));
        }
        assert!(!peer_blocked(peer));
        assert_eq!(register_peer_failure(peer), 1);
        clear_peer_failures(peer);
    }

    #[test]
    fn loopback_peers_are_told_apart_by_credential() {
        let v4: IpAddr = "127.0.0.1".parse().unwrap();
        let v6: IpAddr = "::1".parse().unwrap();
        let mapped: IpAddr = "::ffff:127.0.0.1".parse().unwrap();
        let other_loop: IpAddr = "127.8.8.8".parse().unwrap();
        let lan: IpAddr = "192.168.1.20".parse().unwrap();
        let mapped_lan: IpAddr = "::ffff:192.168.1.20".parse().unwrap();
        assert!(is_local_peer(v4));
        assert!(is_local_peer(v6));
        assert!(is_local_peer(mapped));
        assert!(is_local_peer(other_loop));
        assert!(!is_local_peer(lan));
        assert!(!is_local_peer(mapped_lan));
        assert!(!is_local_peer("0.0.0.0".parse().unwrap()));

        let thunderbird = failure_key(v4, "me@aster.test", "good-password");
        assert_eq!(thunderbird, failure_key(v6, "ME@aster.test", "good-password"));
        assert_eq!(thunderbird, failure_key(mapped, "me@aster.test", "good-password"));
        assert_ne!(thunderbird, failure_key(v4, "me@aster.test", "stale-password"));
        assert_ne!(thunderbird, failure_key(v4, "other@aster.test", "good-password"));
        assert_ne!(
            failure_key(v4, "ab", "c"),
            failure_key(v4, "a", "bc"),
        );
        assert_eq!(failure_key(lan, "me@aster.test", "x"), FailureKey::Peer(lan));
        assert_eq!(failure_key(lan, "me@aster.test", "y"), FailureKey::Peer(lan));
        let tag = credential_tag("me@aster.test", "good-password");
        assert!(!tag.iter().all(|b| *b == 0));
        let long = "p".repeat(64 * 1024);
        assert_ne!(credential_tag("me", &long), credential_tag("me", &long[1..]));
    }

    #[test]
    fn a_stale_local_client_does_not_lock_out_the_others() {
        let _g = throttle_test_lock().lock().unwrap_or_else(|e| e.into_inner());
        let local: IpAddr = "127.0.0.1".parse().unwrap();
        let stale = failure_key(local, "me@aster.test", "removed-password-1");
        let good = failure_key(local, "me@aster.test", "current-password-1");
        let guess = failure_key(local, "me@aster.test", "guess-password-1");
        clear_peer_failures(stale);
        clear_peer_failures(good);
        clear_peer_failures(guess);
        for _ in 0..PEER_FAIL_LIMIT + 5 {
            register_peer_failure(stale);
        }
        assert!(peer_blocked(stale));
        assert!(!peer_blocked(good));
        assert!(!peer_blocked(guess));
        assert!(!peer_blocked(FailureKey::Peer(local)));
        clear_peer_failures(good);
        assert!(peer_blocked(stale));
        clear_peer_failures(stale);
    }

    #[test]
    fn the_failure_table_stays_bounded() {
        let _g = throttle_test_lock().lock().unwrap_or_else(|e| e.into_inner());
        let local: IpAddr = "127.0.0.1".parse().unwrap();
        for n in 0..PEER_TABLE_MAX + 50 {
            register_peer_failure(failure_key(local, "flood", &format!("guess-{n}")));
        }
        let size = peer_failures().lock().unwrap().len();
        assert!(size <= PEER_TABLE_MAX);
        for n in 0..PEER_TABLE_MAX + 50 {
            clear_peer_failures(failure_key(local, "flood", &format!("guess-{n}")));
        }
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
        let _g = throttle_test_lock().lock().unwrap_or_else(|e| e.into_inner());
        reset_auth_throttle();
        let start = Instant::now();
        for _ in 0..AUTH_FAIL_FREE {
            register_auth_failure().await;
        }
        assert!(start.elapsed() < Duration::from_millis(AUTH_FAIL_STEP_MS));
        reset_auth_throttle();
    }

    #[tokio::test]
    async fn throttle_delays_after_threshold() {
        let _g = throttle_test_lock().lock().unwrap_or_else(|e| e.into_inner());
        reset_auth_throttle();
        for _ in 0..AUTH_FAIL_FREE {
            register_auth_failure().await;
        }
        let start = Instant::now();
        register_auth_failure().await;
        assert!(start.elapsed() >= Duration::from_millis(AUTH_FAIL_STEP_MS));
        reset_auth_throttle();
    }

    #[tokio::test]
    async fn throttle_reset_clears_counter() {
        let _g = throttle_test_lock().lock().unwrap_or_else(|e| e.into_inner());
        reset_auth_throttle();
        let guard = auth_throttle().lock().unwrap();
        assert_eq!(guard.0, 0);
    }

    async fn sign_in(auth: &Arc<JmapAuth>, peer: &str, user: &str, pass: &str) -> Result<String, StatusCode> {
        let raw = base64::engine::general_purpose::STANDARD.encode(format!("{user}:{pass}").as_bytes());
        let request = axum::http::Request::builder()
            .header(header::AUTHORIZATION, format!("Basic {raw}"))
            .body(())
            .unwrap();
        let (mut parts, _) = request.into_parts();
        let addr: SocketAddr = peer.parse().unwrap();
        parts.extensions.insert(ConnectInfo(addr));
        AuthedAccount::from_request_parts(&mut parts, auth)
            .await
            .map(|account| account.email)
            .map_err(|response| response.status())
    }

    #[tokio::test]
    async fn a_success_keeps_other_clients_failures_and_the_shared_delay() {
        let _g = throttle_test_lock().lock().unwrap_or_else(|e| e.into_inner());
        reset_auth_throttle();
        let dir = tempfile::tempdir().unwrap();
        let db = Arc::new(crate::db::Database::open_with_key(dir.path(), &[5u8; 32]).unwrap());
        let passwords = Arc::new(AppPasswords::new(db));
        let good = "wxyz-good-pass-word";
        passwords.store("calendar", good).unwrap();
        let session = crate::auth::vault_freshness::tests::session_with(None, None);
        let email = session.email.clone();
        let auth = Arc::new(JmapAuth {
            passwords,
            session: Arc::new(RwLock::new(session)),
        });
        let stale = "wxyz-stale-pass-word";

        for _ in 0..PEER_FAIL_LIMIT {
            assert_eq!(sign_in(&auth, "127.0.0.1:50001", &email, stale).await, Err(StatusCode::UNAUTHORIZED));
        }
        assert_eq!(
            sign_in(&auth, "127.0.0.1:50002", &email, stale).await,
            Err(StatusCode::TOO_MANY_REQUESTS)
        );
        assert_eq!(
            sign_in(&auth, "[::1]:50003", &email, good).await,
            Ok(email.clone())
        );
        assert_eq!(
            sign_in(&auth, "127.0.0.1:50004", &email, good).await,
            Ok(email.clone())
        );
        assert_eq!(
            sign_in(&auth, "127.0.0.1:50005", &email, stale).await,
            Err(StatusCode::TOO_MANY_REQUESTS)
        );
        assert!(auth_throttle().lock().unwrap().0 >= PEER_FAIL_LIMIT);

        assert_eq!(
            sign_in(&auth, "127.0.0.1:50006", "someone@else.test", good).await,
            Err(StatusCode::UNAUTHORIZED)
        );
        assert_eq!(
            sign_in(&auth, "127.0.0.1:50007", &email, good).await,
            Ok(email.clone())
        );

        let lan = "192.168.77.5:50008";
        let lan_key = FailureKey::Peer("192.168.77.5".parse().unwrap());
        clear_peer_failures(lan_key);
        reset_auth_throttle();
        for n in 0..PEER_FAIL_LIMIT {
            assert_eq!(
                sign_in(&auth, lan, &email, &format!("wxyz-guess-{n}")).await,
                Err(StatusCode::UNAUTHORIZED)
            );
        }
        assert_eq!(sign_in(&auth, lan, &email, good).await, Err(StatusCode::TOO_MANY_REQUESTS));
        assert_eq!(sign_in(&auth, "127.0.0.1:50009", &email, good).await, Ok(email.clone()));
        clear_peer_failures(lan_key);
        assert_eq!(sign_in(&auth, lan, &email, good).await, Ok(email.clone()));
        clear_peer_failures(failure_key("127.0.0.1".parse().unwrap(), &email, stale));
        reset_auth_throttle();
    }
}
