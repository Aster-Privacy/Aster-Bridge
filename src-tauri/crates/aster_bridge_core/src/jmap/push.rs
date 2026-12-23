//
// Aster Communications Inc.
//
// Copyright (c) 2026 Aster Communications Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later
//
use std::collections::{HashMap, HashSet};

use tokio::sync::broadcast;

use super::state::{snapshot_all_states, StateChange};
use crate::db::Database;

pub fn push_state(states: &HashMap<String, String>) -> String {
    let sum: u128 = states
        .values()
        .filter_map(|s| s.parse::<u64>().ok())
        .map(u128::from)
        .sum();
    sum.to_string()
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TypeFilter {
    All,
    Only(HashSet<String>),
}

impl TypeFilter {
    pub fn from_query(raw: &str) -> Self {
        let names: HashSet<String> = raw
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(String::from)
            .collect();
        if names.is_empty() || names.contains("*") {
            TypeFilter::All
        } else {
            TypeFilter::Only(names)
        }
    }

    pub fn retain(&self, changed: &mut HashMap<String, String>) {
        if let TypeFilter::Only(names) = self {
            changed.retain(|k, _| names.contains(k));
        }
    }
}

pub struct StateTracker {
    known: HashMap<String, String>,
}

impl StateTracker {
    pub fn new(known: HashMap<String, String>) -> Self {
        Self { known }
    }

    pub fn push_state(&self) -> String {
        push_state(&self.known)
    }

    pub fn observe(&mut self, changed: HashMap<String, String>) -> HashMap<String, String> {
        let mut moved = HashMap::new();
        for (ty, state) in changed {
            if self.known.get(&ty) != Some(&state) {
                self.known.insert(ty.clone(), state.clone());
                moved.insert(ty, state);
            }
        }
        moved
    }

    pub fn resync(
        &mut self,
        rx: &mut broadcast::Receiver<StateChange>,
        db: &Database,
    ) -> HashMap<String, String> {
        *rx = rx.resubscribe();
        self.observe(snapshot_all_states(db))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn states(pairs: &[(&str, &str)]) -> HashMap<String, String> {
        pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect()
    }

    #[test]
    fn push_state_changes_when_any_type_moves() {
        let a = push_state(&states(&[("Email", "1"), ("Mailbox", "2")]));
        let b = push_state(&states(&[("Email", "1"), ("Mailbox", "3")]));
        let c = push_state(&states(&[("Email", "2"), ("Mailbox", "2")]));
        assert_ne!(a, b);
        assert_ne!(a, c);
        assert_eq!(a, push_state(&states(&[("Mailbox", "2"), ("Email", "1")])));
    }

    #[test]
    fn a_star_or_an_empty_list_means_every_type() {
        assert_eq!(TypeFilter::from_query("*"), TypeFilter::All);
        assert_eq!(TypeFilter::from_query(""), TypeFilter::All);
        assert_eq!(TypeFilter::from_query("Email,*"), TypeFilter::All);
    }

    #[test]
    fn a_comma_list_names_the_types_to_keep() {
        let filter = TypeFilter::from_query("Email, Thread");
        let mut changed = states(&[("Email", "1"), ("Mailbox", "1"), ("Thread", "1")]);
        filter.retain(&mut changed);
        let mut kept: Vec<_> = changed.keys().cloned().collect();
        kept.sort();
        assert_eq!(kept, vec!["Email", "Thread"]);
    }

    #[test]
    fn the_tracker_reports_only_types_that_moved() {
        let mut tracker = StateTracker::new(states(&[("Email", "1"), ("Mailbox", "1")]));
        let moved = tracker.observe(states(&[("Email", "1"), ("Mailbox", "2")]));
        assert_eq!(moved, states(&[("Mailbox", "2")]));
        assert!(tracker.observe(states(&[("Mailbox", "2")])).is_empty());
        assert_eq!(tracker.push_state(), "3");
    }

    #[test]
    fn a_resync_reports_the_current_state_and_skips_queued_ones() {
        let dir = tempfile::tempdir().unwrap();
        let db = Database::open_with_key(dir.path(), &[3u8; 32]).unwrap();
        let (tx, mut rx) = broadcast::channel(2);
        let mut tracker = StateTracker::new(snapshot_all_states(&db));
        for _ in 0..5 {
            let state = db.jmap_state_bump("Email").unwrap().to_string();
            tx.send(StateChange { changed: states(&[("Email", &state)]) }).unwrap();
        }
        assert!(matches!(rx.try_recv(), Err(broadcast::error::TryRecvError::Lagged(_))));
        assert_eq!(tracker.resync(&mut rx, &db), states(&[("Email", "5")]));
        assert!(matches!(rx.try_recv(), Err(broadcast::error::TryRecvError::Empty)));
        tx.send(StateChange { changed: states(&[("Email", "6")]) }).unwrap();
        assert_eq!(tracker.observe(rx.try_recv().unwrap().changed), states(&[("Email", "6")]));
    }
}
