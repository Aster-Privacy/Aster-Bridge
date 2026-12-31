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
use std::collections::{BTreeMap, HashSet};

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

const DIGEST_BYTES: usize = 16;
const MAX_ENTRIES: usize = 1024;
const MAX_TOTAL_ENTRIES: usize = 4096;
const MAX_SENDERS: usize = 256;
const UNVOUCHED_SLACK: usize = 256;
const GLOBAL_FLOOR_KEY: &str = "*";
const PENDING_PREFIX: char = '?';
const FUTURE_MS: u64 = 24 * 60 * 60 * 1000;
const MAX_SAFE_INTEGER: u64 = (1 << 53) - 1;

pub type StoredRecords = BTreeMap<String, String>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Freshness {
    Fresh,
    Replayed,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Entry {
    k: String,
    m: String,
    t: u64,
    unvouched: bool,
}

impl Entry {
    fn pending(&self) -> bool {
        self.m.starts_with(PENDING_PREFIX)
    }

    fn order(&self) -> (u64, &str, &str) {
        (self.t, &self.k, &self.m)
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Record {
    floor: u64,
    entries: Vec<Entry>,
}

#[derive(Debug, Clone, Default)]
pub struct VaultReplay(Option<Value>);

pub struct Sighting<'a> {
    pub sender: &'a str,
    pub key: &'a str,
    pub message: &'a str,
    pub sent_at: u64,
    pub vouched: bool,
}

fn short_digest(value: &str) -> String {
    STANDARD.encode(&Sha256::digest(value.as_bytes())[..DIGEST_BYTES])
}

pub fn replay_key(conversation_id: &str, snonce: &str) -> Option<String> {
    let decoded = STANDARD.decode(snonce).ok().filter(|bytes| !bytes.is_empty())?;
    Some(short_digest(&format!("{}\n{}", conversation_id, STANDARD.encode(decoded))))
}

pub fn replay_message(identity: &str) -> String {
    short_digest(identity)
}

fn count(value: Option<&Value>) -> Option<u64> {
    let value = value?;
    let number = value.as_u64().or_else(|| {
        value
            .as_f64()
            .filter(|n| *n >= 0.0 && n.fract() == 0.0 && *n <= MAX_SAFE_INTEGER as f64)
            .map(|n| n as u64)
    })?;
    (number <= MAX_SAFE_INTEGER).then_some(number)
}

fn normalize(value: &Value) -> Record {
    let mut seen = HashSet::new();
    let entries = value
        .get("e")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|entry| {
            let text = |name| entry.get(name).and_then(Value::as_str).filter(|s| !s.is_empty());
            let (k, m, t) = (text("k")?, text("m")?, count(entry.get("t"))?);
            let flag = entry.get("u");
            let unvouched = flag.and_then(Value::as_bool) == Some(true) || count(flag) == Some(1);
            seen.insert(k.to_string()).then(|| Entry {
                k: k.to_string(),
                m: m.to_string(),
                t,
                unvouched,
            })
        })
        .collect();
    Record { floor: count(value.get("f")).unwrap_or(0), entries }
}

fn encode(record: &Record) -> String {
    let entries: Vec<Value> = record
        .entries
        .iter()
        .map(|entry| {
            let mut value = json!({ "k": entry.k, "m": entry.m, "t": entry.t });
            if entry.unvouched {
                value["u"] = json!(1);
            }
            value
        })
        .collect();
    json!({ "f": record.floor, "e": entries }).to_string()
}

fn cap(mut record: Record) -> Record {
    record.entries.sort_by(|a, b| a.order().cmp(&b.order()));
    let loose_pending: Vec<&Entry> = record.entries.iter().filter(|e| e.unvouched && e.pending()).collect();
    let slack = loose_pending.len().min(UNVOUCHED_SLACK);
    if record.entries.len() <= MAX_ENTRIES + slack {
        return record;
    }
    let excess = record.entries.len() - MAX_ENTRIES - slack;
    let mut dropped: HashSet<String> = record
        .entries
        .iter()
        .filter(|e| e.unvouched && !e.pending())
        .take(excess)
        .map(|e| e.k.clone())
        .collect();
    let spare = loose_pending.len().saturating_sub(UNVOUCHED_SLACK);
    dropped.extend(loose_pending.iter().take(spare).map(|e| e.k.clone()));
    let held = record.entries.len() - dropped.len();
    let room = MAX_ENTRIES + (loose_pending.len() - spare).min(UNVOUCHED_SLACK);
    if held > room {
        let resolved = record.entries.iter().filter(|e| !e.unvouched && !e.pending());
        let waiting = record.entries.iter().filter(|e| !e.unvouched && e.pending());
        for entry in resolved.chain(waiting).take(held - room) {
            record.floor = record.floor.max(entry.t).max(1);
            dropped.insert(entry.k.clone());
        }
    }
    record.entries.retain(|e| !dropped.contains(&e.k));
    record
}

fn settle(mut record: Record, limit: u64) -> Record {
    record.floor = record.floor.min(limit);
    for entry in &mut record.entries {
        entry.t = entry.t.min(limit);
    }
    record
}

fn merge(first: Record, second: Record) -> Record {
    let known: HashSet<String> = first.entries.iter().map(|e| e.k.clone()).collect();
    let mut entries = first.entries;
    for entry in &mut entries {
        if entry.unvouched
            && second.entries.iter().any(|o| !o.unvouched && o.k == entry.k && o.m == entry.m)
        {
            entry.unvouched = false;
        }
    }
    entries.extend(second.entries.into_iter().filter(|e| !known.contains(&e.k)));
    cap(Record { floor: first.floor.max(second.floor), entries })
}

fn bound(records: &mut BTreeMap<String, Record>, global: &mut u64) {
    let recency = |r: &Record| r.entries.iter().map(|e| e.t).max().unwrap_or(0).max(r.floor);
    let excess = records.len().saturating_sub(MAX_SENDERS);
    if excess > 0 {
        let vouched_any = |r: &Record| r.floor > 0 || r.entries.iter().any(|e| !e.unvouched);
        let mut ranked: Vec<(bool, u64, String)> =
            records.iter().map(|(s, r)| (vouched_any(r), recency(r), s.clone())).collect();
        ranked.sort();
        for (_, _, sender) in ranked.into_iter().take(excess) {
            let Some(record) = records.remove(&sender) else { continue };
            let vouched = record.entries.iter().filter(|e| !e.unvouched).map(|e| e.t).max();
            if record.floor > 0 || vouched.is_some() {
                *global = (*global).max(record.floor).max(vouched.unwrap_or(0)).max(1);
            }
        }
    }
    let total: usize = records.values().map(|r| r.entries.len()).sum();
    if total <= MAX_TOTAL_ENTRIES {
        return;
    }
    let mut ranked: Vec<(bool, bool, u64, String, String, String)> = records
        .iter()
        .flat_map(|(sender, r)| {
            r.entries
                .iter()
                .map(|e| (!e.unvouched, e.pending(), e.t, sender.clone(), e.k.clone(), e.m.clone()))
        })
        .collect();
    ranked.sort();
    for (vouched, _, t, sender, key, _) in ranked.into_iter().take(total - MAX_TOTAL_ENTRIES) {
        let Some(record) = records.get_mut(&sender) else { continue };
        if vouched {
            record.floor = record.floor.max(t).max(1);
        }
        record.entries.retain(|e| e.k != key);
    }
}

impl VaultReplay {
    pub fn from_value(value: Option<&Value>) -> Self {
        Self(value.filter(|v| !v.is_null()).cloned())
    }

    fn record_for(&self, sender: &str) -> Option<Record> {
        let empty = Record::default();
        let Some(value) = &self.0 else {
            return Some(empty);
        };
        let map = value.as_object()?;
        let mut merged = empty;
        for (name, stored) in map {
            let global = name == GLOBAL_FLOOR_KEY;
            if !global && crate::crypto::recipient_trust::canonical_pin_address(name) != sender {
                continue;
            }
            if !stored.is_object() {
                return None;
            }
            let record = normalize(stored);
            if global {
                merged.floor = merged.floor.max(record.floor);
            } else {
                merged = merge(merged, record);
            }
        }
        Some(merged)
    }
}

pub fn claim(stored: &mut StoredRecords, vault: &VaultReplay, sighting: &Sighting<'_>, now_ms: u64) -> Freshness {
    let sender = crate::crypto::recipient_trust::canonical_pin_address(sighting.sender);
    if sender.is_empty() || sender == GLOBAL_FLOOR_KEY {
        return Freshness::Unknown;
    }
    let Some(shared) = vault.record_for(&sender) else {
        return Freshness::Unknown;
    };
    let mut records = BTreeMap::new();
    let mut global = 0;
    for (name, text) in stored.iter() {
        let Ok(value) = serde_json::from_str::<Value>(text) else {
            return Freshness::Unknown;
        };
        if name == GLOBAL_FLOOR_KEY {
            global = normalize(&value).floor;
        } else {
            records.insert(name.clone(), normalize(&value));
        }
    }
    let limit = now_ms.saturating_add(FUTURE_MS);
    let local = records.remove(&sender).unwrap_or_default();
    let mut record = settle(merge(local, shared), limit);
    record.floor = record.floor.max(global.min(limit));
    if let Some(prior) = record.entries.iter().find(|e| e.k == sighting.key) {
        return if prior.m == sighting.message { Freshness::Fresh } else { Freshness::Replayed };
    }
    if sighting.sent_at > limit.min(MAX_SAFE_INTEGER) {
        return Freshness::Unknown;
    }
    if record.floor > 0 && sighting.sent_at <= record.floor {
        return Freshness::Replayed;
    }
    record.entries.push(Entry {
        k: sighting.key.to_string(),
        m: sighting.message.to_string(),
        t: sighting.sent_at,
        unvouched: !sighting.vouched,
    });
    records.insert(sender.clone(), cap(record));
    bound(&mut records, &mut global);
    let kept = records
        .get(&sender)
        .is_some_and(|r| r.entries.iter().any(|e| e.k == sighting.key));
    *stored = records.iter().map(|(name, r)| (name.clone(), encode(r))).collect();
    if global > 0 {
        stored.insert(GLOBAL_FLOOR_KEY.to_string(), encode(&Record { floor: global, entries: Vec::new() }));
    }
    if kept {
        Freshness::Fresh
    } else {
        Freshness::Unknown
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: u64 = 1_800_000_000_000;
    const SENDER: &str = "bob@astermail.org";

    fn sighting<'a>(sender: &'a str, key: &'a str, message: &'a str, sent_at: u64, vouched: bool) -> Sighting<'a> {
        Sighting { sender, key, message, sent_at, vouched }
    }

    fn seen(stored: &mut StoredRecords, key: &str, message: &str, sent_at: u64) -> Freshness {
        claim(stored, &VaultReplay::default(), &sighting(SENDER, key, message, sent_at, true), NOW)
    }

    #[test]
    fn digests_match_the_other_apps() {
        assert_eq!(replay_key("c", "AAEC").unwrap(), STANDARD.encode(&Sha256::digest(b"c\nAAEC")[..16]));
        assert_eq!(replay_message("item:dh:5"), STANDARD.encode(&Sha256::digest(b"item:dh:5")[..16]));
        assert!(replay_key("c", "!!").is_none());
    }

    #[test]
    fn the_same_copy_under_the_same_item_stays_fresh() {
        let mut stored = StoredRecords::new();
        assert_eq!(seen(&mut stored, "k", "m", NOW), Freshness::Fresh);
        assert_eq!(seen(&mut stored, "k", "m", NOW), Freshness::Fresh);
        assert_eq!(seen(&mut stored, "k", "other", NOW), Freshness::Replayed);
    }

    #[test]
    fn a_send_time_far_ahead_is_unknown_and_not_recorded() {
        let mut stored = StoredRecords::new();
        assert_eq!(seen(&mut stored, "k", "m", NOW + 25 * 60 * 60 * 1000), Freshness::Unknown);
        assert!(stored.is_empty());
    }

    #[test]
    fn the_vault_record_counts_under_an_older_spelling_and_the_global_floor() {
        let vault = VaultReplay::from_value(Some(&json!({
            "B.ob@AsterMail.org": { "f": 0, "e": [{ "k": "k", "m": "first", "t": 1 }] },
            "*": { "f": 100, "e": [] }
        })));
        let mut stored = StoredRecords::new();
        let replayed = claim(&mut stored, &vault, &sighting(SENDER, "k", "second", NOW, true), NOW);
        let below = claim(&mut stored, &vault, &sighting(SENDER, "j", "m", 100, true), NOW);
        assert_eq!((replayed, below), (Freshness::Replayed, Freshness::Replayed));
    }

    #[test]
    fn an_unreadable_vault_record_is_unknown() {
        for value in [json!("text"), json!({ SENDER: 4 })] {
            let vault = VaultReplay::from_value(Some(&value));
            let mut stored = StoredRecords::new();
            assert_eq!(claim(&mut stored, &vault, &sighting(SENDER, "k", "m", NOW, true), NOW), Freshness::Unknown);
        }
    }

    #[test]
    fn an_entry_pushed_out_by_the_limit_is_still_refused() {
        let mut stored = StoredRecords::new();
        for index in 0..=MAX_ENTRIES as u64 {
            assert_eq!(seen(&mut stored, &format!("k{index}"), "m", 10 + index), Freshness::Fresh);
        }
        assert_eq!(seen(&mut stored, "k0", "m", 10), Freshness::Replayed);
    }

    #[test]
    fn senders_nobody_vouched_for_raise_no_floor() {
        let mut stored = StoredRecords::new();
        for index in 0..(MAX_SENDERS + 4) {
            let sender = format!("s{index}@example.com");
            claim(&mut stored, &VaultReplay::default(), &sighting(&sender, "k", "m", NOW, false), NOW);
        }
        assert!(stored.len() <= MAX_SENDERS);
        assert!(!stored.contains_key(GLOBAL_FLOOR_KEY));
        assert_eq!(seen(&mut stored, "old", "m", 5), Freshness::Fresh);
    }
}
