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
const PEER_SLOT_WAIT: Duration = Duration::from_secs(5);
const BASIC_REALM: &str = r#"Basic realm="Aster Bridge", charset="UTF-8""#;

#[cfg(not(test))]
fn auth_throttle() -> &'static Mutex<(u32, Instant)> {
    static STATE: OnceLock<Mutex<(u32, Instant)>> = OnceLock::new();
    STATE.get_or_init(|| Mutex::new((0, Instant::now())))
}

#[cfg(test)]
fn auth_throttle() -> &'static Mutex<(u32, Instant)> {
    thread_local! {
        static STATE: &'static Mutex<(u32, Instant)> =
            Box::leak(Box::new(Mutex::new((0, Instant::now()))));
    }
    STATE.with(|state| *state)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum FailureKey {
    Peer(IpAddr),
    Local([u8; 16]),
    Repeat(IpAddr, [u8; 16]),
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

fn peer_bucket(peer: IpAddr) -> IpAddr {
    match peer {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => {
                let prefix = u128::from(v6) & !((1u128 << 64) - 1);
                IpAddr::V6(std::net::Ipv6Addr::from(prefix))
            }
        },
    }
}

fn failure_key(peer: IpAddr, user: &str, pass: &str) -> FailureKey {
    if is_local_peer(peer) {
        FailureKey::Local(credential_tag(user, pass))
    } else {
        FailureKey::Peer(peer_bucket(peer))
    }
}

fn repeat_key(peer: IpAddr, user: &str, pass: &str) -> Option<FailureKey> {
    (!is_local_peer(peer)).then(|| FailureKey::Repeat(peer_bucket(peer), credential_tag(user, pass)))
}

struct PeerEntry {
    failures: u32,
    in_flight: u32,
    start: Instant,
}

impl PeerEntry {
    fn fresh() -> Self {
        Self {
            failures: 0,
            in_flight: 0,
            start: Instant::now(),
        }
    }

    fn roll_window(&mut self) {
        if self.start.elapsed() > AUTH_FAIL_WINDOW {
            self.failures = 0;
            self.start = Instant::now();
        }
    }

    fn idle(&self) -> bool {
        self.failures == 0 && self.in_flight == 0
    }
}

fn peer_failures() -> &'static Mutex<HashMap<FailureKey, PeerEntry>> {
    static STATE: OnceLock<Mutex<HashMap<FailureKey, PeerEntry>>> = OnceLock::new();
    STATE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn peer_settled() -> &'static tokio::sync::Notify {
    static NOTIFY: OnceLock<tokio::sync::Notify> = OnceLock::new();
    NOTIFY.get_or_init(tokio::sync::Notify::new)
}

fn peer_table() -> std::sync::MutexGuard<'static, HashMap<FailureKey, PeerEntry>> {
    peer_failures().lock().unwrap_or_else(|e| e.into_inner())
}

fn peer_blocked(key: FailureKey) -> bool {
    let mut table = peer_table();
    let Some(entry) = table.get_mut(&key) else {
        return false;
    };
    entry.roll_window();
    if entry.idle() {
        table.remove(&key);
        return false;
    }
    entry.failures >= PEER_FAIL_LIMIT
}

fn make_room(table: &mut HashMap<FailureKey, PeerEntry>, key: FailureKey) -> bool {
    if table.len() < PEER_TABLE_MAX || table.contains_key(&key) {
        return true;
    }
    table.retain(|_, entry| entry.in_flight > 0 || entry.start.elapsed() <= AUTH_FAIL_WINDOW);
    if table.len() < PEER_TABLE_MAX {
        return true;
    }
    let oldest = table
        .iter()
        .filter(|(_, entry)| entry.in_flight == 0)
        .min_by_key(|(_, entry)| entry.start)
        .map(|(key, _)| *key);
    match oldest {
        Some(oldest) => {
            table.remove(&oldest);
            true
        }
        None => false,
    }
}

fn register_peer_failure(key: FailureKey) -> u32 {
    let mut table = peer_table();
    if !make_room(&mut table, key) {
        return PEER_FAIL_LIMIT;
    }
    let entry = table.entry(key).or_insert_with(PeerEntry::fresh);
    entry.roll_window();
    entry.failures = entry.failures.saturating_add(1);
    entry.failures
}

#[cfg(test)]
fn clear_peer_failures(key: FailureKey) {
    let mut table = peer_table();
    if let Some(entry) = table.get_mut(&key) {
        entry.failures = 0;
        entry.start = Instant::now();
        if entry.in_flight == 0 {
            table.remove(&key);
        }
    }
    drop(table);
    peer_settled().notify_waiters();
}

#[cfg(test)]
pub(crate) fn peer_with_one_attempt_left(peer: IpAddr) {
    let key = FailureKey::Peer(peer_bucket(peer));
    clear_peer_failures(key);
    for _ in 1..PEER_FAIL_LIMIT {
        register_peer_failure(key);
    }
}

tokio::task_local! {
    pub(crate) static MAIL_PEER: IpAddr;
}

pub(crate) async fn check_mail_attempt(
    user: &str,
    pass: &str,
    verify: impl std::future::Future<Output = VerifyOutcome>,
) -> VerifyOutcome {
    let Ok(peer) = MAIL_PEER.try_with(|ip| *ip) else {
        return verify.await;
    };
    let key = failure_key(peer, user, pass);
    let repeat = repeat_key(peer, user, pass);
    if !peer_blocked(key) && repeat.is_some_and(peer_blocked) {
        return VerifyOutcome::NoMatch;
    }
    let slot = match wait_for_slot(key).await {
        Ok(slot) => slot,
        Err(Refusal::Limit) if matches!(key, FailureKey::Local(_)) => return VerifyOutcome::NoMatch,
        Err(_) => return VerifyOutcome::Busy,
    };
    let outcome = verify.await;
    match &outcome {
        VerifyOutcome::Matched(_) => slot.matched(),
        VerifyOutcome::NoMatch => slot.failed_with(repeat),
        VerifyOutcome::Busy => slot.released(),
    }
    outcome
}

pub(crate) async fn pause_after_mail_failure(connection_failures: u32) {
    let (_, shared) = note_auth_failure();
    let own = Duration::from_millis(AUTH_FAIL_STEP_MS.saturating_mul(1u64 << connection_failures.min(5)));
    tokio::time::sleep(shared.map_or(own, |shared| shared.max(own))).await;
}

enum Reservation {
    Granted(AttemptSlot),
    Blocked,
    Wait,
    Full,
}

fn try_reserve(key: FailureKey) -> Reservation {
    let mut table = peer_table();
    if !make_room(&mut table, key) {
        return Reservation::Full;
    }
    let entry = table.entry(key).or_insert_with(PeerEntry::fresh);
    entry.roll_window();
    if entry.failures >= PEER_FAIL_LIMIT {
        return Reservation::Blocked;
    }
    if entry.failures.saturating_add(entry.in_flight) >= PEER_FAIL_LIMIT {
        return Reservation::Wait;
    }
    entry.in_flight += 1;
    Reservation::Granted(AttemptSlot { key, settled: false })
}

enum Refusal {
    Limit,
    Busy,
}

async fn reserve_attempt(key: FailureKey) -> Result<AttemptSlot, Response> {
    wait_for_slot(key).await.map_err(|refusal| match refusal {
        Refusal::Limit => too_many_failures(),
        Refusal::Busy => busy(),
    })
}

async fn wait_for_slot(key: FailureKey) -> Result<AttemptSlot, Refusal> {
    let deadline = tokio::time::Instant::now() + PEER_SLOT_WAIT;
    loop {
        let mut settled = std::pin::pin!(peer_settled().notified());
        settled.as_mut().enable();
        match try_reserve(key) {
            Reservation::Granted(slot) => return Ok(slot),
            Reservation::Blocked => return Err(Refusal::Limit),
            Reservation::Full => return Err(Refusal::Busy),
            Reservation::Wait => {
                if tokio::time::timeout_at(deadline, settled).await.is_err() {
                    return Err(Refusal::Busy);
                }
            }
        }
    }
}

enum Settle {
    Matched,
    Failed,
    Released,
}

struct AttemptSlot {
    key: FailureKey,
    settled: bool,
}

impl AttemptSlot {
    fn matched(mut self) {
        self.settle(Settle::Matched);
    }

    fn failed(mut self) {
        self.settle(Settle::Failed);
    }

    fn failed_with(self, repeat: Option<FailureKey>) {
        if repeat.is_some_and(|key| register_peer_failure(key) > 1) {
            self.released();
        } else {
            self.failed();
        }
    }

    fn released(mut self) {
        self.settle(Settle::Released);
    }

    fn settle(&mut self, how: Settle) {
        if self.settled {
            return;
        }
        self.settled = true;
        let mut table = peer_table();
        let entry = table.entry(self.key).or_insert_with(PeerEntry::fresh);
        entry.in_flight = entry.in_flight.saturating_sub(1);
        entry.roll_window();
        match how {
            Settle::Matched => {
                entry.failures = 0;
                entry.start = Instant::now();
            }
            Settle::Failed => entry.failures = entry.failures.saturating_add(1),
            Settle::Released => {}
        }
        if entry.idle() {
            table.remove(&self.key);
        }
        drop(table);
        peer_settled().notify_waiters();
    }
}

impl Drop for AttemptSlot {
    fn drop(&mut self) {
        self.settle(Settle::Failed);
    }
}

fn basic_credentials(value: &str) -> Option<(String, Zeroizing<String>)> {
    let (scheme, rest) = value.trim().split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("basic") {
        return None;
    }
    let decoded = Zeroizing::new(
        base64::engine::general_purpose::STANDARD
            .decode(rest.trim())
            .ok()?,
    );
    let decoded_str = std::str::from_utf8(&decoded).ok()?;
    let (user, pass) = decoded_str.split_once(':')?;
    Some((user.to_string(), Zeroizing::new(pass.to_string())))
}

fn note_auth_failure() -> (u32, Option<Duration>) {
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
}

async fn register_auth_failure() -> u32 {
    let (total, delay) = note_auth_failure();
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

async fn reject_credentials(slot: Option<AttemptSlot>, repeat: Option<FailureKey>) -> Response {
    if let Some(slot) = slot {
        slot.failed_with(repeat);
    }
    let failures = register_auth_failure().await;
    tracing::info!(failures, "dav auth failed");
    unauthorized()
}

pub struct AuthedAccount {
    pub email: String,
    pub password: crate::auth::app_passwords::PasswordWatch,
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
        if peer.is_some_and(|ip| !is_local_peer(ip) && peer_blocked(FailureKey::Peer(peer_bucket(ip)))) {
            return Err(too_many_failures());
        }

        let header_value = parts
            .headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .map(|s| Zeroizing::new(s.to_string()));

        let Some(value) = header_value else {
            return Err(unauthorized());
        };

        let Some((user, pass)) = basic_credentials(&value) else {
            return Err(unauthorized());
        };
        let key = peer.map(|ip| failure_key(ip, &user, &pass));
        let repeat = peer.and_then(|ip| repeat_key(ip, &user, &pass));
        if key.is_some_and(|key| matches!(key, FailureKey::Local(_)) && peer_blocked(key))
            || repeat.is_some_and(peer_blocked)
        {
            return Err(too_many_failures());
        }

        let (expected_email, user_ok) = {
            let s = auth_state.session.read().await;
            (s.email.clone(), s.accepts_login_name(&user))
        };
        let slot = match key {
            Some(key) => Some(reserve_attempt(key).await?),
            None => None,
        };
        if !user_ok {
            if auth_state.passwords.spend_verify(&pass).await == VerifyOutcome::Busy {
                if let Some(slot) = slot {
                    slot.released();
                }
                return Err(busy());
            }
            return Err(reject_credentials(slot, repeat).await);
        }

        let password_id = match auth_state.passwords.verify_outcome(&user, &pass).await {
            VerifyOutcome::Matched(id) => id,
            VerifyOutcome::Busy => {
                if let Some(slot) = slot {
                    slot.released();
                }
                return Err(busy());
            }
            VerifyOutcome::NoMatch => return Err(reject_credentials(slot, repeat).await),
        };
        if let Some(slot) = slot {
            slot.matched();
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
            password: auth_state.passwords.watch(&password_id),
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
        assert_eq!(*pass, "secret-pw");
    }

    #[test]
    fn basic_scheme_is_matched_without_case() {
        let raw = base64::engine::general_purpose::STANDARD.encode(b"user@x.com:pw:with:colons");
        for scheme in ["basic", "BASIC", "BaSiC"] {
            let (user, pass) = basic_credentials(&format!("{} {}", scheme, raw)).unwrap();
            assert_eq!(user, "user@x.com");
            assert_eq!(*pass, "pw:with:colons");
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
            table.insert(
                peer,
                PeerEntry {
                    failures: PEER_FAIL_LIMIT,
                    in_flight: 0,
                    start: stale,
                },
            );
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

        let signed_in_client = failure_key(v4, "me@aster.test", "good-password");
        assert_eq!(signed_in_client, failure_key(v6, "ME@aster.test", "good-password"));
        assert_eq!(signed_in_client, failure_key(mapped, "me@aster.test", "good-password"));
        assert_ne!(signed_in_client, failure_key(v4, "me@aster.test", "stale-password"));
        assert_ne!(signed_in_client, failure_key(v4, "other@aster.test", "good-password"));
        assert_ne!(
            failure_key(v4, "ab", "c"),
            failure_key(v4, "a", "bc"),
        );
        assert_eq!(failure_key(lan, "me@aster.test", "x"), FailureKey::Peer(lan));
        assert_eq!(failure_key(lan, "me@aster.test", "y"), FailureKey::Peer(lan));
        assert_eq!(failure_key(mapped_lan, "me@aster.test", "x"), FailureKey::Peer(lan));
        let v6_a: IpAddr = "2001:db8:1:2:aaaa::1".parse().unwrap();
        let v6_b: IpAddr = "2001:db8:1:2:ffff:1:2:3".parse().unwrap();
        let v6_other: IpAddr = "2001:db8:1:3::1".parse().unwrap();
        assert_eq!(failure_key(v6_a, "me", "x"), failure_key(v6_b, "me", "y"));
        assert_ne!(failure_key(v6_a, "me", "x"), failure_key(v6_other, "me", "x"));
        assert_eq!(
            failure_key(v6_a, "me", "x"),
            FailureKey::Peer("2001:db8:1:2::".parse().unwrap())
        );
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

    #[test]
    fn mail_failures_persist_between_connections_and_are_peer_scoped() {
        let _g = throttle_test_lock().lock().unwrap_or_else(|e| e.into_inner());
        let peer: IpAddr = "192.0.2.61".parse().unwrap();
        let key = FailureKey::Peer(peer_bucket(peer));
        clear_peer_failures(key);
        let attempt = |ip, n: u32| async move {
            let pass = format!("typed-{n}");
            MAIL_PEER
                .scope(ip, check_mail_attempt("me@aster.test", &pass, async { VerifyOutcome::NoMatch }))
                .await
        };
        tokio::runtime::Builder::new_current_thread().enable_time().build().unwrap().block_on(async {
            for n in 0..PEER_FAIL_LIMIT {
                assert!(matches!(attempt(peer, n).await, VerifyOutcome::NoMatch));
            }
            assert!(matches!(attempt(peer, PEER_FAIL_LIMIT).await, VerifyOutcome::Busy));
            let other = "198.51.100.42".parse().unwrap();
            assert!(matches!(attempt(other, 0).await, VerifyOutcome::NoMatch));
            clear_peer_failures(FailureKey::Peer(peer_bucket(other)));
        });
        clear_peer_failures(key);
    }

    async fn mail_attempt(peer: IpAddr, pass: &str, outcome: VerifyOutcome) -> VerifyOutcome {
        MAIL_PEER
            .scope(peer, check_mail_attempt("me@aster.test", pass, async move { outcome }))
            .await
    }

    #[tokio::test]
    async fn an_outdated_mail_app_leaves_the_others_signed_in() {
        let _g = throttle_test_lock().lock().unwrap_or_else(|e| e.into_inner());
        for ip in ["127.0.0.1", "192.0.2.62"] {
            let peer: IpAddr = ip.parse().unwrap();
            for _ in 0..PEER_FAIL_LIMIT * 2 {
                assert_eq!(
                    mail_attempt(peer, "outdated-mail-password", VerifyOutcome::NoMatch).await,
                    VerifyOutcome::NoMatch
                );
            }
            let good = VerifyOutcome::Matched("current".to_string());
            assert_eq!(mail_attempt(peer, "current-mail-password", good.clone()).await, good);
        }
    }

    #[tokio::test]
    async fn many_connections_with_the_right_password_all_sign_in() {
        let _g = throttle_test_lock().lock().unwrap_or_else(|e| e.into_inner());
        let peer: IpAddr = "127.0.0.1".parse().unwrap();
        let mut tasks = Vec::new();
        for _ in 0..PEER_FAIL_LIMIT * 4 {
            tasks.push(tokio::spawn(MAIL_PEER.scope(peer, async {
                check_mail_attempt("me@aster.test", "many-connections", async {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                    VerifyOutcome::Matched("current".to_string())
                })
                .await
            })));
        }
        for task in tasks {
            assert_eq!(task.await.unwrap(), VerifyOutcome::Matched("current".to_string()));
        }
    }

    #[tokio::test(start_paused = true)]
    async fn the_mail_delay_keeps_growing_across_connections() {
        reset_auth_throttle();
        let mut waits = Vec::new();
        for _ in 0..30 {
            let started = tokio::time::Instant::now();
            pause_after_mail_failure(1).await;
            waits.push(started.elapsed());
        }
        assert!(waits[0] < Duration::from_millis(500), "{waits:?}");
        assert!(waits[15] > waits[8], "{waits:?}");
        assert!(waits[29] >= Duration::from_millis(AUTH_FAIL_STEP_MS * u64::from(AUTH_FAIL_MAX_STEPS)), "{waits:?}");
        reset_auth_throttle();
    }

    #[test]
    fn attempts_in_flight_count_against_the_peer_limit() {
        let _g = throttle_test_lock().lock().unwrap_or_else(|e| e.into_inner());
        let peer = FailureKey::Peer("10.9.9.21".parse().unwrap());
        clear_peer_failures(peer);
        let mut slots = Vec::new();
        for _ in 0..PEER_FAIL_LIMIT {
            match try_reserve(peer) {
                Reservation::Granted(slot) => slots.push(slot),
                _ => panic!("a slot under the limit was refused"),
            }
        }
        assert!(matches!(try_reserve(peer), Reservation::Wait));
        assert!(!peer_blocked(peer));
        slots.pop().unwrap().released();
        let slot = match try_reserve(peer) {
            Reservation::Granted(slot) => slot,
            _ => panic!("a released slot was not handed back"),
        };
        drop(slot);
        assert_eq!(peer_failures().lock().unwrap().get(&peer).unwrap().failures, 1);
        for slot in slots.drain(..) {
            slot.failed();
        }
        assert!(matches!(try_reserve(peer), Reservation::Blocked));
        assert!(peer_blocked(peer));
        clear_peer_failures(peer);
        assert!(!peer_blocked(peer));
    }

    #[test]
    fn a_match_clears_failures_without_losing_other_attempts() {
        let _g = throttle_test_lock().lock().unwrap_or_else(|e| e.into_inner());
        let peer = FailureKey::Peer("10.9.9.22".parse().unwrap());
        clear_peer_failures(peer);
        for _ in 0..3 {
            register_peer_failure(peer);
        }
        let first = match try_reserve(peer) {
            Reservation::Granted(slot) => slot,
            _ => panic!("a slot under the limit was refused"),
        };
        let second = match try_reserve(peer) {
            Reservation::Granted(slot) => slot,
            _ => panic!("a slot under the limit was refused"),
        };
        first.matched();
        {
            let table = peer_failures().lock().unwrap();
            let entry = table.get(&peer).unwrap();
            assert_eq!(entry.failures, 0);
            assert_eq!(entry.in_flight, 1);
        }
        second.failed();
        assert_eq!(peer_failures().lock().unwrap().get(&peer).unwrap().failures, 1);
        clear_peer_failures(peer);
        assert!(peer_failures().lock().unwrap().get(&peer).is_none());
    }

    #[tokio::test]
    async fn a_waiting_attempt_is_refused_once_the_others_fail() {
        let _g = throttle_test_lock().lock().unwrap_or_else(|e| e.into_inner());
        let peer = FailureKey::Peer("10.9.9.23".parse().unwrap());
        clear_peer_failures(peer);
        let mut slots = Vec::new();
        for _ in 0..PEER_FAIL_LIMIT {
            slots.push(reserve_attempt(peer).await.ok().unwrap());
        }
        let waiter = tokio::spawn(async move { reserve_attempt(peer).await.err().map(|r| r.status()) });
        tokio::task::yield_now().await;
        for slot in slots.drain(..) {
            slot.failed();
        }
        assert_eq!(waiter.await.unwrap(), Some(StatusCode::TOO_MANY_REQUESTS));
        clear_peer_failures(peer);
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
