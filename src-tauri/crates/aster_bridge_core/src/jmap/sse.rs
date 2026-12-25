//
// Aster Communications Inc.
//
// Copyright (c) 2026 Aster Communications Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later
//
use std::collections::HashMap;
use std::convert::Infallible;
use std::sync::Arc;
use std::time::Duration;

use axum::extract::{Query, State};
use axum::http::HeaderMap;
use axum::response::sse::{Event, Sse};
use futures_util::stream::Stream;
use serde::Deserialize;
use serde_json::json;
use tokio::sync::broadcast;
use tokio::sync::broadcast::error::RecvError;

use super::auth::AuthedAccount;
use super::push::{StateTracker, TypeFilter};
use super::server::AppState;
use super::state::{snapshot_all_states, StateChange};
use crate::db::Database;
use crate::shutdown::ConnectionShutdown;

const DEFAULT_PING_SECS: u64 = 30;
const MIN_PING_SECS: u64 = 5;
const MAX_PING_SECS: u64 = 300;

#[derive(Deserialize)]
pub struct SseParams {
    #[serde(default)]
    pub types: String,
    #[serde(default)]
    pub closeafter: String,
    #[serde(default)]
    pub ping: Option<String>,
}

fn ping_interval(raw: Option<&str>) -> Option<Duration> {
    let secs = raw
        .map(str::trim)
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(DEFAULT_PING_SECS);
    if secs == 0 {
        return None;
    }
    Some(Duration::from_secs(secs.clamp(MIN_PING_SECS, MAX_PING_SECS)))
}

struct StreamConfig {
    types: TypeFilter,
    close_after_state: bool,
    ping: Option<Duration>,
    last_event_id: Option<String>,
}

pub async fn eventsource(
    auth: AuthedAccount,
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(params): Query<SseParams>,
) -> Sse<impl Stream<Item = Result<Event, Infallible>>> {
    let account_id = state.ctx.account_id().await;
    let rx = state.ctx.broadcaster.subscribe();
    let config = StreamConfig {
        types: TypeFilter::from_query(&params.types),
        close_after_state: params.closeafter == "state",
        ping: ping_interval(params.ping.as_deref()),
        last_event_id: headers
            .get("last-event-id")
            .and_then(|v| v.to_str().ok())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty()),
    };
    Sse::new(state_stream(
        account_id,
        state.ctx.db.clone(),
        rx,
        state.shutdown.clone(),
        async move { auth.password.removed().await },
        config,
    ))
}

fn state_event(account_id: &str, changed: HashMap<String, String>, push_state: &str) -> Event {
    Event::default()
        .id(push_state)
        .event("state")
        .data(
            json!({
                "@type": "StateChange",
                "changed": { account_id: changed },
            })
            .to_string(),
        )
}

fn state_stream(
    account_id: String,
    db: Arc<Database>,
    mut rx: broadcast::Receiver<StateChange>,
    shutdown: ConnectionShutdown,
    signed_out: impl std::future::Future<Output = ()>,
    config: StreamConfig,
) -> impl Stream<Item = Result<Event, Infallible>> {
    enum Step {
        Changed(HashMap<String, String>),
        Ping,
        Stop,
    }

    async_stream::stream! {
        let current = snapshot_all_states(&db);
        let mut tracker = StateTracker::new(current.clone());

        let known_to_client = config.last_event_id.as_deref() == Some(tracker.push_state().as_str());
        if !known_to_client {
            let mut initial = current;
            config.types.retain(&mut initial);
            if !initial.is_empty() {
                yield Ok::<_, Infallible>(state_event(&account_id, initial, &tracker.push_state()));
                if config.close_after_state {
                    return;
                }
            }
        }

        let closed = shutdown.closed();
        tokio::pin!(closed);
        tokio::pin!(signed_out);
        let mut next_ping = config.ping.map(|d| tokio::time::Instant::now() + d);
        loop {
            let step = tokio::select! {
                biased;
                _ = &mut closed => Step::Stop,
                _ = &mut signed_out => Step::Stop,
                msg = rx.recv() => match msg {
                    Ok(change) => Step::Changed(tracker.observe(change.changed)),
                    Err(RecvError::Lagged(_)) => Step::Changed(tracker.resync(&mut rx, &db)),
                    Err(RecvError::Closed) => Step::Stop,
                },
                _ = async {
                    match next_ping {
                        Some(at) => tokio::time::sleep_until(at).await,
                        None => std::future::pending::<()>().await,
                    }
                } => Step::Ping,
            };
            match step {
                Step::Stop => break,
                Step::Ping => {
                    let interval = config.ping.map(|d| d.as_secs()).unwrap_or(0);
                    yield Ok(Event::default().event("ping").data(json!({ "interval": interval }).to_string()));
                    next_ping = config.ping.map(|d| tokio::time::Instant::now() + d);
                }
                Step::Changed(mut changed) => {
                    config.types.retain(&mut changed);
                    if changed.is_empty() {
                        continue;
                    }
                    yield Ok(state_event(&account_id, changed, &tracker.push_state()));
                    if config.close_after_state {
                        break;
                    }
                    next_ping = config.ping.map(|d| tokio::time::Instant::now() + d);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures_util::StreamExt;

    fn test_db() -> (Arc<Database>, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let db = Arc::new(Database::open_with_key(dir.path(), &[3u8; 32]).unwrap());
        (db, dir)
    }

    fn config() -> StreamConfig {
        StreamConfig {
            types: TypeFilter::All,
            close_after_state: false,
            ping: None,
            last_event_id: None,
        }
    }

    fn changed(pairs: &[(&str, &str)]) -> StateChange {
        StateChange {
            changed: pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect(),
        }
    }

    fn start(
        db: &Arc<Database>,
        tx: &broadcast::Sender<StateChange>,
        config: StreamConfig,
    ) -> std::pin::Pin<Box<impl Stream<Item = Result<Event, Infallible>>>> {
        Box::pin(state_stream(
            "acct1".to_string(),
            db.clone(),
            tx.subscribe(),
            ConnectionShutdown::never(),
            std::future::pending(),
            config,
        ))
    }

    async fn text(stream: &mut (impl Stream<Item = Result<Event, Infallible>> + Unpin)) -> String {
        let ev = stream.next().await.expect("stream ended").unwrap();
        format!("{:?}", ev)
    }

    async fn nothing_within(
        stream: &mut (impl Stream<Item = Result<Event, Infallible>> + Unpin),
        ms: u64,
    ) -> bool {
        tokio::time::timeout(Duration::from_millis(ms), stream.next()).await.is_err()
    }

    #[test]
    fn a_ping_of_zero_turns_pings_off() {
        assert_eq!(ping_interval(Some("0")), None);
    }

    #[test]
    fn a_ping_is_kept_between_the_server_limits() {
        assert_eq!(ping_interval(Some("1")), Some(Duration::from_secs(MIN_PING_SECS)));
        assert_eq!(ping_interval(Some("60")), Some(Duration::from_secs(60)));
        assert_eq!(ping_interval(Some("100000")), Some(Duration::from_secs(MAX_PING_SECS)));
    }

    #[test]
    fn a_missing_or_unreadable_ping_gets_the_default() {
        for raw in [None, Some(""), Some("soon"), Some("-4")] {
            assert_eq!(ping_interval(raw), Some(Duration::from_secs(DEFAULT_PING_SECS)));
        }
    }

    #[tokio::test]
    async fn the_first_event_is_a_state_change_with_the_current_states() {
        let (db, _dir) = test_db();
        db.jmap_state_bump("Email").unwrap();
        let (tx, _rx) = broadcast::channel(8);
        let mut s = start(&db, &tx, config());
        let first = text(&mut s).await;
        assert!(first.contains("event: state"), "{first}");
        assert!(first.contains("StateChange"), "{first}");
        assert!(first.contains(r#"\"Email\":\"1\""#), "{first}");
        assert!(first.contains(r#"\"Mailbox\":\"0\""#), "{first}");
    }

    #[tokio::test]
    async fn events_carry_an_id_that_changes_with_the_state() {
        let (db, _dir) = test_db();
        let (tx, _rx) = broadcast::channel(8);
        let mut s = start(&db, &tx, config());
        let first = text(&mut s).await;
        assert!(first.contains("id: 0"), "{first}");
        db.jmap_state_bump("Email").unwrap();
        tx.send(changed(&[("Email", "1")])).unwrap();
        let second = text(&mut s).await;
        assert!(second.contains("id: 1"), "{second}");
    }

    #[tokio::test]
    async fn the_types_filter_limits_the_initial_event_and_later_ones() {
        let (db, _dir) = test_db();
        let (tx, _rx) = broadcast::channel(8);
        let mut s = start(
            &db,
            &tx,
            StreamConfig { types: TypeFilter::from_query("Mailbox"), ..config() },
        );
        let first = text(&mut s).await;
        assert!(first.contains("Mailbox"), "{first}");
        assert!(!first.contains("Email"), "{first}");
        assert!(!first.contains("Thread"), "{first}");

        tx.send(changed(&[("Email", "1"), ("Thread", "1")])).unwrap();
        assert!(nothing_within(&mut s, 100).await, "an unsubscribed type was pushed");

        tx.send(changed(&[("Email", "2"), ("Mailbox", "1")])).unwrap();
        let next = text(&mut s).await;
        assert!(next.contains(r#"\"Mailbox\":\"1\""#), "{next}");
        assert!(!next.contains("Email"), "{next}");
    }

    #[tokio::test]
    async fn a_change_that_repeats_the_known_state_is_not_pushed() {
        let (db, _dir) = test_db();
        db.jmap_state_bump("Email").unwrap();
        let (tx, _rx) = broadcast::channel(8);
        let mut s = start(&db, &tx, config());
        let _ = text(&mut s).await;
        tx.send(changed(&[("Email", "1")])).unwrap();
        assert!(nothing_within(&mut s, 100).await);
    }

    #[tokio::test]
    async fn a_stream_that_falls_behind_gets_the_current_state_once() {
        let (db, _dir) = test_db();
        let (tx, _rx) = broadcast::channel(2);
        let mut s = start(&db, &tx, config());
        let _ = text(&mut s).await;
        for _ in 0..5 {
            let state = db.jmap_state_bump("Email").unwrap().to_string();
            tx.send(changed(&[("Email", &state)])).unwrap();
        }
        let next = text(&mut s).await;
        assert!(next.contains(r#"\"Email\":\"5\""#), "{next}");
        assert!(nothing_within(&mut s, 100).await, "an earlier state was pushed again");
    }

    #[tokio::test]
    async fn closeafter_state_ends_the_stream_after_the_first_state_event() {
        let (db, _dir) = test_db();
        let (tx, _rx) = broadcast::channel(8);
        let mut s = start(&db, &tx, StreamConfig { close_after_state: true, ..config() });
        let _ = text(&mut s).await;
        assert!(s.next().await.is_none());
    }

    #[tokio::test]
    async fn a_client_that_is_up_to_date_waits_for_the_next_change() {
        let (db, _dir) = test_db();
        db.jmap_state_bump("Email").unwrap();
        let (tx, _rx) = broadcast::channel(8);
        let mut s = start(
            &db,
            &tx,
            StreamConfig {
                last_event_id: Some("1".to_string()),
                close_after_state: true,
                ..config()
            },
        );
        assert!(nothing_within(&mut s, 100).await, "an up to date client got an event at once");

        db.jmap_state_bump("Email").unwrap();
        tx.send(changed(&[("Email", "2")])).unwrap();
        let ev = text(&mut s).await;
        assert!(ev.contains(r#"\"Email\":\"2\""#), "{ev}");
        assert!(s.next().await.is_none(), "closeafter=state kept the stream open");
    }

    #[tokio::test]
    async fn a_client_that_missed_changes_gets_the_current_state_again() {
        let (db, _dir) = test_db();
        db.jmap_state_bump("Email").unwrap();
        db.jmap_state_bump("Email").unwrap();
        let (tx, _rx) = broadcast::channel(8);
        let mut s = start(&db, &tx, StreamConfig { last_event_id: Some("1".to_string()), ..config() });
        let ev = text(&mut s).await;
        assert!(ev.contains(r#"\"Email\":\"2\""#), "{ev}");
        assert!(ev.contains("id: 2"), "{ev}");
    }

    #[tokio::test(start_paused = true)]
    async fn a_ping_event_reports_the_interval_and_restarts_after_each_event() {
        let (db, _dir) = test_db();
        let (tx, _rx) = broadcast::channel(8);
        let mut s = start(&db, &tx, StreamConfig { ping: Some(Duration::from_secs(10)), ..config() });
        let _ = text(&mut s).await;

        tokio::time::sleep(Duration::from_secs(6)).await;
        db.jmap_state_bump("Email").unwrap();
        tx.send(changed(&[("Email", "1")])).unwrap();
        let _ = text(&mut s).await;

        tokio::time::sleep(Duration::from_secs(6)).await;
        assert!(nothing_within(&mut s, 1).await, "a ping came before its interval had passed");

        let ping = text(&mut s).await;
        assert!(ping.contains("event: ping"), "{ping}");
        assert!(ping.contains(r#"{\"interval\":10}"#), "{ping}");
        assert!(!ping.contains("id:"), "{ping}");
    }

    #[tokio::test(start_paused = true)]
    async fn no_ping_events_are_sent_when_pings_are_off() {
        let (db, _dir) = test_db();
        let (tx, _rx) = broadcast::channel(8);
        let mut s = start(&db, &tx, config());
        let _ = text(&mut s).await;
        assert!(nothing_within(&mut s, 3_600_000).await);
    }
}
