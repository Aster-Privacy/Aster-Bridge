//
// Aster Communications Inc.
//
// Copyright (c) 2026 Aster Communications Inc.
//
// This file is part of this project.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the AGPLv3 as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// AGPLv3 for more details.
//
// You should have received a copy of the AGPLv3
// along with this program. If not, see <https://www.gnu.org/licenses/>.
//

use std::collections::HashMap;
use std::future::Future;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use tokio::time::Instant;

use crate::crypto::sender_key_retirement::{
    current_standing, history_standing, IdentityHistoryEntry, SenderKeyStanding,
};

pub const LOOKUP_TTL: Duration = Duration::from_secs(5 * 60);
pub const PQ_MISSING_TTL: Duration = Duration::from_secs(15 * 60);
const BACKOFF_BASE: Duration = Duration::from_secs(2);
const BACKOFF_MAX: Duration = Duration::from_secs(5 * 60);
const RETRY_AFTER_MAX: Duration = Duration::from_secs(60 * 60);
const MAX_ENTRIES: usize = 2000;

static GENERATION: AtomicU64 = AtomicU64::new(0);
static SERIAL: AtomicU64 = AtomicU64::new(0);

pub fn invalidate_all() {
    GENERATION.fetch_add(1, Ordering::SeqCst);
}

pub fn generation() -> u64 {
    GENERATION.load(Ordering::SeqCst)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LookupFailure {
    Throttled(Option<u64>),
    Failed,
}

pub trait SenderKeySource {
    fn current_key(&self, email: &str) -> impl Future<Output = Result<Option<String>, LookupFailure>> + Send;
    fn history(&self, email: &str) -> impl Future<Output = Result<Vec<IdentityHistoryEntry>, LookupFailure>> + Send;
}

#[derive(Debug, Clone)]
struct Cached<V> {
    value: V,
    fetched_at: Instant,
    serial: u64,
}

#[derive(Default)]
struct Backoff {
    blocked_until: Option<Instant>,
    failures: u32,
}

impl Backoff {
    fn blocked(&self, now: Instant) -> bool {
        self.blocked_until.is_some_and(|until| now < until)
    }

    fn note_success(&mut self) {
        self.failures = 0;
        self.blocked_until = None;
    }

    fn note_throttled(&mut self, retry_after_secs: Option<u64>, now: Instant) {
        self.failures = (self.failures + 1).min(16);
        let exponential = BACKOFF_BASE
            .saturating_mul(1u32 << (self.failures - 1).min(16))
            .min(BACKOFF_MAX);
        let hinted = Duration::from_secs(retry_after_secs.unwrap_or(0)).min(RETRY_AFTER_MAX);
        let until = now + exponential.max(hinted);
        self.blocked_until = Some(self.blocked_until.map_or(until, |current| current.max(until)));
    }
}

struct Slot<V> {
    entry: Option<Cached<V>>,
    flight: Arc<tokio::sync::Mutex<()>>,
    epoch: u64,
}

impl<V> Default for Slot<V> {
    fn default() -> Self {
        Self { entry: None, flight: Arc::new(tokio::sync::Mutex::new(())), epoch: 0 }
    }
}

struct LookupCache<V> {
    generation_of: fn() -> u64,
    state: Mutex<CacheState<V>>,
}

struct CacheState<V> {
    generation: u64,
    slots: HashMap<String, Slot<V>>,
}

impl<V: Clone> LookupCache<V> {
    fn new(generation_of: fn() -> u64) -> Self {
        Self {
            generation_of,
            state: Mutex::new(CacheState { generation: generation_of(), slots: HashMap::new() }),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, CacheState<V>> {
        let mut state = self.state.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        let current = (self.generation_of)();
        if state.generation != current {
            state.generation = current;
            state.slots.clear();
        }
        state
    }

    fn usable(entry: &Cached<V>, now: Instant, ttl: Duration, refresh_at_or_before: Option<u64>) -> bool {
        now.saturating_duration_since(entry.fetched_at) < ttl
            && refresh_at_or_before.map_or(true, |threshold| entry.serial > threshold)
    }

    async fn get<F, Fut>(
        &self,
        key: &str,
        ttl: Duration,
        refresh_at_or_before: Option<u64>,
        backoff: &Mutex<Backoff>,
        fetch: F,
    ) -> Option<Cached<V>>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = Result<V, LookupFailure>>,
    {
        let flight = {
            let mut state = self.lock();
            let slot = state.slots.entry(key.to_string()).or_default();
            if let Some(entry) = slot.entry.as_ref() {
                if Self::usable(entry, Instant::now(), ttl, refresh_at_or_before) {
                    return Some(entry.clone());
                }
            }
            slot.flight.clone()
        };
        let _turn = flight.lock().await;
        let (mark_generation, mark_epoch) = {
            let mut state = self.lock();
            let mark_generation = state.generation;
            let slot = state.slots.entry(key.to_string()).or_default();
            if let Some(entry) = slot.entry.as_ref() {
                if Self::usable(entry, Instant::now(), ttl, refresh_at_or_before) {
                    return Some(entry.clone());
                }
            }
            (mark_generation, slot.epoch)
        };
        if backoff.lock().unwrap_or_else(|poisoned| poisoned.into_inner()).blocked(Instant::now()) {
            return None;
        }
        match fetch().await {
            Ok(value) => {
                backoff.lock().unwrap_or_else(|poisoned| poisoned.into_inner()).note_success();
                let cached = Cached {
                    value,
                    fetched_at: Instant::now(),
                    serial: SERIAL.fetch_add(1, Ordering::SeqCst) + 1,
                };
                let mut state = self.lock();
                if state.generation == mark_generation {
                    if state.slots.len() >= MAX_ENTRIES && !state.slots.contains_key(key) {
                        state.slots.retain(|_, slot| Arc::strong_count(&slot.flight) > 1);
                    }
                    let slot = state.slots.entry(key.to_string()).or_default();
                    if slot.epoch == mark_epoch {
                        slot.entry = Some(cached.clone());
                    }
                }
                Some(cached)
            }
            Err(LookupFailure::Throttled(retry_after)) => {
                backoff
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .note_throttled(retry_after, Instant::now());
                None
            }
            Err(LookupFailure::Failed) => None,
        }
    }

    fn invalidate(&self, key: &str) {
        let mut state = self.lock();
        let slot = state.slots.entry(key.to_string()).or_default();
        slot.entry = None;
        slot.epoch = slot.epoch.wrapping_add(1);
    }
}

struct Evaluation {
    standing: SenderKeyStanding,
    oldest: u64,
    stamp: (u64, u64),
}

pub struct SenderKeyDirectory {
    ttl: Duration,
    generation_of: fn() -> u64,
    backoffs: Mutex<HashMap<String, Arc<Mutex<Backoff>>>>,
    current: LookupCache<Option<String>>,
    history: LookupCache<Vec<IdentityHistoryEntry>>,
    judged: Mutex<HashMap<String, (u64, u64)>>,
}

impl Default for SenderKeyDirectory {
    fn default() -> Self {
        Self::new(LOOKUP_TTL)
    }
}

impl SenderKeyDirectory {
    pub fn new(ttl: Duration) -> Self {
        Self::with_generation(ttl, generation)
    }

    pub(crate) fn with_generation(ttl: Duration, generation_of: fn() -> u64) -> Self {
        Self {
            ttl,
            generation_of,
            backoffs: Mutex::new(HashMap::new()),
            current: LookupCache::new(generation_of),
            history: LookupCache::new(generation_of),
            judged: Mutex::new(HashMap::new()),
        }
    }

    pub fn shared() -> &'static SenderKeyDirectory {
        static SHARED: OnceLock<SenderKeyDirectory> = OnceLock::new();
        SHARED.get_or_init(SenderKeyDirectory::default)
    }

    pub fn invalidate(&self, scope: &str, email: &str) {
        let key = format!("{}|{}", scope, email);
        self.current.invalidate(&key);
        self.history.invalidate(&key);
    }

    pub async fn standing<S: SenderKeySource>(
        &self,
        scope: &str,
        email: &str,
        identity_key: &str,
        received_at_us: Option<i64>,
        source: &S,
    ) -> SenderKeyStanding {
        let key = format!("{}|{}", scope, email);
        let backoff = self.backoff_for(scope);
        let started = SERIAL.load(Ordering::SeqCst);
        let first = self.evaluate(&key, email, identity_key, received_at_us, None, &backoff, source).await;
        if first.standing.confirms()
            || first.standing == SenderKeyStanding::Unavailable
            || (received_at_us.is_none() && first.standing == SenderKeyStanding::Undated)
        {
            return first.standing;
        }
        let judged_key = format!("{}|{}|{}", (self.generation_of)(), key, identity_key);
        if first.oldest > started || self.judged_stamp(&judged_key) == Some(first.stamp) {
            self.remember(judged_key, first.stamp);
            return first.standing;
        }
        let second = self
            .evaluate(&key, email, identity_key, received_at_us, Some(started), &backoff, source)
            .await;
        self.remember(judged_key, second.stamp);
        second.standing
    }

    pub async fn first_published_us<S: SenderKeySource>(
        &self,
        scope: &str,
        email: &str,
        identity_key: &str,
        source: &S,
    ) -> Option<i64> {
        let key = format!("{}|{}", scope, email);
        let backoff = self.backoff_for(scope);
        let history = self
            .history
            .get(&key, self.ttl, None, &backoff, || source.history(email))
            .await?;
        crate::crypto::sender_key_retirement::first_published_at_us(identity_key, &history.value)
    }

    fn backoff_for(&self, scope: &str) -> Arc<Mutex<Backoff>> {
        let mut backoffs = self.backoffs.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        if backoffs.len() >= MAX_ENTRIES && !backoffs.contains_key(scope) {
            backoffs.clear();
        }
        backoffs.entry(scope.to_string()).or_default().clone()
    }

    fn judged_stamp(&self, key: &str) -> Option<(u64, u64)> {
        self.judged.lock().unwrap_or_else(|poisoned| poisoned.into_inner()).get(key).copied()
    }

    fn remember(&self, key: String, stamp: (u64, u64)) {
        let mut judged = self.judged.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        if judged.len() >= MAX_ENTRIES {
            judged.clear();
        }
        judged.insert(key, stamp);
    }

    async fn evaluate<S: SenderKeySource>(
        &self,
        key: &str,
        email: &str,
        identity_key: &str,
        received_at_us: Option<i64>,
        refresh_at_or_before: Option<u64>,
        backoff: &Mutex<Backoff>,
        source: &S,
    ) -> Evaluation {
        let unavailable = Evaluation { standing: SenderKeyStanding::Unavailable, oldest: 0, stamp: (0, 0) };
        let Some(current) = self
            .current
            .get(key, self.ttl, refresh_at_or_before, backoff, || source.current_key(email))
            .await
        else {
            return unavailable;
        };
        let Some(history) = self
            .history
            .get(key, self.ttl, refresh_at_or_before, backoff, || source.history(email))
            .await
        else {
            return unavailable;
        };
        let standing = if current.value.as_deref() == Some(identity_key) {
            current_standing(identity_key, &history.value, received_at_us)
        } else {
            history_standing(identity_key, &history.value, received_at_us)
        };
        Evaluation {
            standing,
            oldest: current.serial.min(history.serial),
            stamp: (current.serial, history.serial),
        }
    }
}

pub struct PqSecretMissCache {
    ttl: Duration,
    generation_of: fn() -> u64,
    marked: Mutex<HashMap<String, Instant>>,
}

impl PqSecretMissCache {
    pub fn new(ttl: Duration) -> Self {
        Self::with_generation(ttl, generation)
    }

    pub(crate) fn with_generation(ttl: Duration, generation_of: fn() -> u64) -> Self {
        Self { ttl, generation_of, marked: Mutex::new(HashMap::new()) }
    }

    pub fn shared() -> &'static PqSecretMissCache {
        static SHARED: OnceLock<PqSecretMissCache> = OnceLock::new();
        SHARED.get_or_init(|| PqSecretMissCache::new(PQ_MISSING_TTL))
    }

    fn key(&self, scope: &str, key_id: u32) -> String {
        format!("{}|{}|{}", (self.generation_of)(), scope, key_id)
    }

    pub fn is_missing(&self, scope: &str, key_id: u32) -> bool {
        let key = self.key(scope, key_id);
        let mut marked = self.marked.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        let fresh = marked
            .get(&key)
            .map(|at| Instant::now().saturating_duration_since(*at) < self.ttl);
        match fresh {
            Some(true) => true,
            Some(false) => {
                marked.remove(&key);
                false
            }
            None => false,
        }
    }

    pub fn mark_missing(&self, scope: &str, key_id: u32) {
        let mut marked = self.marked.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        if marked.len() >= MAX_ENTRIES {
            marked.clear();
        }
        let key = self.key(scope, key_id);
        marked.insert(key, Instant::now());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    const SENDER: &str = "peer@astermail.org";
    const KEY_A: &str = "a2V5LWE=";
    const KEY_B: &str = "a2V5LWI=";

    struct FakeSource {
        current: Mutex<Option<String>>,
        history: Mutex<Vec<IdentityHistoryEntry>>,
        failure: Mutex<Option<LookupFailure>>,
        current_calls: AtomicUsize,
        history_calls: AtomicUsize,
        delay: Duration,
    }

    impl FakeSource {
        fn new(current: &str) -> Self {
            Self {
                current: Mutex::new(Some(current.to_string())),
                history: Mutex::new(vec![Self::published(current)]),
                failure: Mutex::new(None),
                current_calls: AtomicUsize::new(0),
                history_calls: AtomicUsize::new(0),
                delay: Duration::ZERO,
            }
        }

        fn published(key: &str) -> IdentityHistoryEntry {
            IdentityHistoryEntry {
                kem_identity_key: key.to_string(),
                first_published_at: Some("2025-01-01T00:00:00Z".into()),
                last_published_at: None,
            }
        }

        fn publish(&self, key: &str) {
            *self.history.lock().unwrap() = vec![Self::published(key)];
            *self.current.lock().unwrap() = Some(key.to_string());
        }

        fn fail(&self, failure: Option<LookupFailure>) {
            *self.failure.lock().unwrap() = failure;
        }

        fn current_calls(&self) -> usize {
            self.current_calls.load(Ordering::SeqCst)
        }

        fn history_calls(&self) -> usize {
            self.history_calls.load(Ordering::SeqCst)
        }
    }

    impl SenderKeySource for FakeSource {
        fn current_key(&self, _email: &str) -> impl Future<Output = Result<Option<String>, LookupFailure>> + Send {
            self.current_calls.fetch_add(1, Ordering::SeqCst);
            let result = match *self.failure.lock().unwrap() {
                Some(failure) => Err(failure),
                None => Ok(self.current.lock().unwrap().clone()),
            };
            let delay = self.delay;
            async move {
                if !delay.is_zero() {
                    tokio::time::sleep(delay).await;
                }
                result
            }
        }

        fn history(&self, _email: &str) -> impl Future<Output = Result<Vec<IdentityHistoryEntry>, LookupFailure>> + Send {
            self.history_calls.fetch_add(1, Ordering::SeqCst);
            let result = Ok(self.history.lock().unwrap().clone());
            let delay = self.delay;
            async move {
                if !delay.is_zero() {
                    tokio::time::sleep(delay).await;
                }
                result
            }
        }
    }

    static ROTATED: AtomicU64 = AtomicU64::new(0);
    static SIGNED_OUT: AtomicU64 = AtomicU64::new(0);

    fn fixed_generation() -> u64 {
        0
    }

    fn rotated_generation() -> u64 {
        ROTATED.load(Ordering::SeqCst)
    }

    fn signed_out_generation() -> u64 {
        SIGNED_OUT.load(Ordering::SeqCst)
    }

    fn directory() -> SenderKeyDirectory {
        SenderKeyDirectory::with_generation(LOOKUP_TTL, fixed_generation)
    }

    async fn check(directory: &SenderKeyDirectory, scope: &str, key: &str, source: &FakeSource) -> SenderKeyStanding {
        directory.standing(scope, SENDER, key, Some(1_790_000_000_000_000), source).await
    }

    #[tokio::test(start_paused = true)]
    async fn a_directory_without_publication_dates_does_not_confirm_a_sender() {
        let directory = directory();
        let source = FakeSource::new(KEY_A);
        source.history.lock().unwrap().clear();
        assert_eq!(check(&directory, "u1", KEY_A, &source).await, SenderKeyStanding::Undated);
    }

    #[tokio::test(start_paused = true)]
    async fn many_messages_from_one_sender_fetch_the_keys_once() {
        let directory = directory();
        let source = FakeSource::new(KEY_A);
        for _ in 0..25 {
            assert_eq!(check(&directory, "u1", KEY_A, &source).await, SenderKeyStanding::Current);
        }
        assert_eq!(source.current_calls(), 1);
        assert_eq!(source.history_calls(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn many_messages_with_an_unlisted_key_fetch_the_keys_once() {
        let directory = directory();
        let source = FakeSource::new(KEY_A);
        for _ in 0..25 {
            assert_eq!(check(&directory, "u1", KEY_B, &source).await, SenderKeyStanding::Unlisted);
        }
        assert_eq!(source.current_calls(), 1);
        assert_eq!(source.history_calls(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn concurrent_lookups_share_one_fetch() {
        let directory = directory();
        let mut source = FakeSource::new(KEY_A);
        source.delay = Duration::from_millis(100);
        let checks = (0..20).map(|_| check(&directory, "u1", KEY_A, &source));
        let results = futures_util::future::join_all(checks).await;
        assert!(results.iter().all(|standing| *standing == SenderKeyStanding::Current));
        assert_eq!(source.current_calls(), 1);
        assert_eq!(source.history_calls(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn sign_out_and_key_changes_drop_cached_lookups() {
        let directory = SenderKeyDirectory::with_generation(LOOKUP_TTL, rotated_generation);
        let source = FakeSource::new(KEY_A);
        check(&directory, "u1", KEY_A, &source).await;
        ROTATED.fetch_add(1, Ordering::SeqCst);
        check(&directory, "u1", KEY_A, &source).await;
        assert_eq!(source.current_calls(), 2);
        check(&directory, "u2", KEY_A, &source).await;
        assert_eq!(source.current_calls(), 3);
    }

    #[tokio::test(start_paused = true)]
    async fn a_revoked_key_stops_confirming_once_the_time_limit_passes() {
        let directory = directory();
        let source = FakeSource::new(KEY_A);
        assert_eq!(check(&directory, "u1", KEY_A, &source).await, SenderKeyStanding::Current);
        source.publish(KEY_B);
        tokio::time::advance(LOOKUP_TTL + Duration::from_secs(1)).await;
        assert!(!check(&directory, "u1", KEY_A, &source).await.confirms());
        assert_eq!(source.current_calls(), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn a_revoked_key_stops_confirming_on_a_forced_refresh() {
        let directory = directory();
        let source = FakeSource::new(KEY_A);
        assert_eq!(check(&directory, "u1", KEY_A, &source).await, SenderKeyStanding::Current);
        source.publish(KEY_B);
        directory.invalidate("u1", SENDER);
        assert!(!check(&directory, "u1", KEY_A, &source).await.confirms());
    }

    #[tokio::test(start_paused = true)]
    async fn an_unconfirmed_key_is_refetched_rather_than_trusted_from_cache() {
        let directory = directory();
        let source = FakeSource::new(KEY_A);
        check(&directory, "u1", KEY_A, &source).await;
        source.publish(KEY_B);
        assert_eq!(check(&directory, "u1", KEY_B, &source).await, SenderKeyStanding::Current);
        assert_eq!(source.current_calls(), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn a_rate_limited_lookup_backs_off_until_retry_after() {
        let directory = directory();
        let source = FakeSource::new(KEY_A);
        source.fail(Some(LookupFailure::Throttled(Some(30))));
        assert_eq!(check(&directory, "u1", KEY_A, &source).await, SenderKeyStanding::Unavailable);
        tokio::time::advance(Duration::from_secs(10)).await;
        assert_eq!(check(&directory, "u1", KEY_A, &source).await, SenderKeyStanding::Unavailable);
        assert_eq!(source.current_calls(), 1);
        assert_eq!(source.history_calls(), 0);
        source.fail(None);
        tokio::time::advance(Duration::from_secs(21)).await;
        assert_eq!(check(&directory, "u1", KEY_A, &source).await, SenderKeyStanding::Current);
        assert_eq!(source.current_calls(), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn a_rate_limit_without_a_hint_still_backs_off() {
        let directory = directory();
        let source = FakeSource::new(KEY_A);
        source.fail(Some(LookupFailure::Throttled(None)));
        check(&directory, "u1", KEY_A, &source).await;
        check(&directory, "u1", KEY_A, &source).await;
        assert_eq!(source.current_calls(), 1);
        tokio::time::advance(BACKOFF_BASE + Duration::from_secs(1)).await;
        check(&directory, "u1", KEY_A, &source).await;
        assert_eq!(source.current_calls(), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn a_failed_lookup_is_not_cached_and_never_confirms() {
        let directory = directory();
        let source = FakeSource::new(KEY_A);
        source.fail(Some(LookupFailure::Failed));
        assert_eq!(check(&directory, "u1", KEY_A, &source).await, SenderKeyStanding::Unavailable);
        source.fail(None);
        assert_eq!(check(&directory, "u1", KEY_A, &source).await, SenderKeyStanding::Current);
        assert_eq!(source.current_calls(), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn a_missing_pq_secret_is_remembered_until_the_time_limit() {
        let cache = PqSecretMissCache::with_generation(PQ_MISSING_TTL, fixed_generation);
        assert!(!cache.is_missing("u1", 257_852));
        cache.mark_missing("u1", 257_852);
        assert!(cache.is_missing("u1", 257_852));
        assert!(!cache.is_missing("u2", 257_852));
        assert!(!cache.is_missing("u1", 257_853));
        tokio::time::advance(PQ_MISSING_TTL).await;
        assert!(!cache.is_missing("u1", 257_852));
    }

    #[tokio::test(start_paused = true)]
    async fn sign_out_forgets_missing_pq_secrets() {
        let cache = PqSecretMissCache::with_generation(PQ_MISSING_TTL, signed_out_generation);
        cache.mark_missing("u1", 257_852);
        SIGNED_OUT.fetch_add(1, Ordering::SeqCst);
        assert!(!cache.is_missing("u1", 257_852));
    }

    #[test]
    fn invalidate_all_moves_the_shared_generation() {
        let before = generation();
        invalidate_all();
        assert!(generation() > before);
    }
}
