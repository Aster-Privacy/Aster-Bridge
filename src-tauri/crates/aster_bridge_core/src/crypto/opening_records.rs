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

use base64::Engine;
use sha2::{Digest, Sha256};

const DIGEST_BYTES: usize = 16;
const SHARED_KEY_LABEL: &[u8] = b"aster-bridge-opening-v2";
const MAX_WIRE_NUMBER: u64 = (1 << 53) - 1;
const U32_RANGE: u64 = 1 << 32;
const GLOBAL_FLOOR_KEY: &str = "*";
const EVICTED_FILTER_BYTES: usize = 4096;
const EVICTED_FILTER_HASHES: u64 = 7;
const EVICTED_FILTER_BITS: u64 = (EVICTED_FILTER_BYTES * 8) as u64;
const FNV_PRIME: u32 = 0x0100_0193;
const FNV_FIRST_SEED: u32 = 0x811c_9dc5;
const FNV_SECOND_SEED: u32 = 0x050c_5d1f;

#[derive(Clone, Default)]
struct SenderRecord {
    owners: HashMap<String, Vec<String>>,
    floor: u64,
    evicted: Option<Vec<u8>>,
}

#[derive(Clone, Default)]
pub struct OpeningRecords {
    senders: HashMap<String, SenderRecord>,
    global_floor: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecordedOwner {
    Absent,
    Same,
    Other,
    Conflicting,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpeningKeys {
    shared: Vec<String>,
    legacy: Vec<String>,
}

fn short_digest(value: &[u8]) -> String {
    let digest = Sha256::digest(value);
    base64::engine::general_purpose::STANDARD.encode(&digest[..DIGEST_BYTES])
}

fn lenient_decode(value: &str) -> Option<Vec<u8>> {
    let mut text: String = value
        .chars()
        .filter(|c| !matches!(c, ' ' | '\t' | '\n' | '\r' | '\u{0c}'))
        .collect();
    if text.len().is_multiple_of(4) {
        for _ in 0..2 {
            if text.ends_with('=') {
                text.pop();
            }
        }
    }
    if text.len() % 4 == 1 {
        return None;
    }
    let engine = base64::engine::GeneralPurpose::new(
        &base64::alphabet::STANDARD,
        base64::engine::GeneralPurposeConfig::new()
            .with_decode_padding_mode(base64::engine::DecodePaddingMode::RequireNone)
            .with_decode_allow_trailing_bits(true),
    );
    engine.decode(text.as_bytes()).ok()
}

fn decoded_part(value: Option<&serde_json::Value>) -> Option<Vec<u8>> {
    let text = value?.as_str().filter(|s| !s.is_empty())?;
    lenient_decode(text)
}

fn canonical_text(value: &str) -> String {
    if value.is_empty() {
        return String::new();
    }
    lenient_decode(value)
        .map(|bytes| base64::engine::general_purpose::STANDARD.encode(bytes))
        .unwrap_or_else(|| value.to_string())
}

fn wire_message_number(value: Option<&serde_json::Value>) -> Option<u64> {
    let value = value?;
    let number = match value.as_u64() {
        Some(n) => n,
        None => {
            let float = value.as_f64()?;
            if float < 0.0 || float.fract() != 0.0 || float > MAX_WIRE_NUMBER as f64 {
                return None;
            }
            float as u64
        }
    };
    (number <= MAX_WIRE_NUMBER).then_some(number % U32_RANGE)
}

fn json_text(value: Option<&serde_json::Value>) -> String {
    match value {
        Some(serde_json::Value::String(s)) => s.clone(),
        Some(serde_json::Value::Number(n)) => n.to_string(),
        _ => String::new(),
    }
}

fn shared_key(ratchet_obj: &serde_json::Value, entry: &serde_json::Value, message_number: u64) -> Option<String> {
    let header = entry.get("header");
    let mut framed = SHARED_KEY_LABEL.to_vec();
    for (index, value) in [
        ratchet_obj.get("sender_identity_key"),
        entry.get("ephemeral_key"),
        header.and_then(|h| h.get("dh_public")),
        entry.get("nonce"),
        entry.get("ciphertext"),
    ]
    .into_iter()
    .enumerate()
    {
        let part = decoded_part(value)?;
        if index < 3 && !crate::crypto::ratchet::is_p256_public(&part) {
            return None;
        }
        framed.extend_from_slice(&(part.len() as u64).to_be_bytes());
        framed.extend_from_slice(&part);
    }
    framed.extend_from_slice(&(message_number as u32).to_be_bytes());
    Some(short_digest(&framed))
}

fn legacy_key(identity: &str, ephemeral: &str, pq_ciphertext: &str, dh_public: &str, message_number: &str) -> String {
    short_digest(["bootstrap", identity, ephemeral, pq_ciphertext, dh_public, message_number].join("\n").as_bytes())
}

fn header_is_unversioned(header: Option<&serde_json::Value>) -> bool {
    header
        .and_then(|h| h.get("v"))
        .and_then(serde_json::Value::as_u64)
        .is_none_or(|version| version < 2)
}

pub fn opening_keys(ratchet_obj: &serde_json::Value, entry: &serde_json::Value) -> Option<OpeningKeys> {
    let header = entry.get("header");
    let raw_number = header.and_then(|h| h.get("message_number"));
    let message_number = wire_message_number(raw_number)?;
    let mut shared = vec![shared_key(ratchet_obj, entry, message_number)?];
    if message_number != 0 && header_is_unversioned(header) {
        shared.extend(shared_key(ratchet_obj, entry, 0));
    }

    let identity = json_text(ratchet_obj.get("sender_identity_key"));
    let ephemeral = json_text(entry.get("ephemeral_key"));
    let dh_public = json_text(header.and_then(|h| h.get("dh_public")));
    let as_sent = legacy_key(
        &identity,
        &ephemeral,
        &json_text(entry.get("pq_ciphertext")),
        &dh_public,
        &json_text(raw_number),
    );
    let handshake_pq = if entry.get("pq_key_id").is_some() {
        canonical_text(&json_text(entry.get("pq_ciphertext")))
    } else {
        String::new()
    };
    let as_encoded = legacy_key(
        &canonical_text(&identity),
        &canonical_text(&ephemeral),
        &handshake_pq,
        &canonical_text(&dh_public),
        &message_number.to_string(),
    );
    let mut legacy = vec![as_sent];
    if !legacy.contains(&as_encoded) {
        legacy.push(as_encoded);
    }
    legacy.retain(|key| !shared.contains(key));
    Some(OpeningKeys { shared, legacy })
}

fn fnv1a(value: &str, seed: u32) -> u32 {
    value
        .encode_utf16()
        .fold(seed, |hash, unit| (hash ^ u32::from(unit)).wrapping_mul(FNV_PRIME))
}

fn evicted_positions(value: &str) -> impl Iterator<Item = usize> {
    let first = u64::from(fnv1a(value, FNV_FIRST_SEED));
    let step = u64::from(fnv1a(value, FNV_SECOND_SEED) | 1);
    (0..EVICTED_FILTER_HASHES).map(move |i| ((first + i * step) % EVICTED_FILTER_BITS) as usize)
}

fn evicted_has(filter: &[u8], value: &str) -> bool {
    evicted_positions(value).all(|position| filter[position >> 3] & (1 << (position & 7)) != 0)
}

#[cfg(test)]
fn evicted_pair(key: &str, owner: &str) -> String {
    format!("{key}\n{owner}")
}

fn decode_evicted(value: Option<&serde_json::Value>) -> Option<Vec<u8>> {
    let text = value?.as_str().filter(|s| !s.is_empty())?;
    let bytes = base64::engine::general_purpose::STANDARD.decode(text).ok()?;
    let canonical = base64::engine::general_purpose::STANDARD.encode(&bytes) == text;
    (canonical && bytes.len() == EVICTED_FILTER_BYTES).then_some(bytes)
}

fn record_floor(record: &serde_json::Value) -> u64 {
    record
        .get("f")
        .and_then(serde_json::Value::as_u64)
        .filter(|floor| *floor <= MAX_WIRE_NUMBER)
        .unwrap_or(0)
}

fn judged(owners: &[&String], aster_id: &str) -> RecordedOwner {
    let mine = short_digest(aster_id.as_bytes());
    if owners.is_empty() {
        RecordedOwner::Absent
    } else if owners.iter().all(|owner| **owner == mine) {
        RecordedOwner::Same
    } else {
        RecordedOwner::Other
    }
}

impl OpeningRecords {
    pub fn from_value(value: Option<&serde_json::Value>) -> Self {
        let mut records = Self::default();
        let Some(map) = value.and_then(|v| v.as_object()) else {
            return records;
        };
        for (sender, record) in map {
            if !record.is_object() || sender.is_empty() {
                continue;
            }
            if sender == GLOBAL_FLOOR_KEY {
                records.global_floor = records.global_floor.max(record_floor(record));
                continue;
            }
            let entries = record.get("e").and_then(|e| e.as_array()).map_or(&[][..], Vec::as_slice);
            let mut owners: HashMap<String, Vec<String>> = HashMap::new();
            for entry in entries {
                let k = entry.get("k").and_then(|v| v.as_str()).filter(|s| !s.is_empty());
                let m = entry.get("m").and_then(|v| v.as_str()).filter(|s| !s.is_empty());
                if let (Some(k), Some(m)) = (k, m) {
                    let found = owners.entry(k.to_string()).or_default();
                    if !found.iter().any(|known| known == m) {
                        found.push(m.to_string());
                    }
                }
            }
            let floor = record_floor(record);
            let evicted = decode_evicted(record.get("x"));
            if owners.is_empty() && floor == 0 && evicted.is_none() {
                continue;
            }
            let known = records.senders.entry(sender.trim().to_lowercase()).or_default();
            for (key, found) in owners {
                let list = known.owners.entry(key).or_default();
                for owner in found {
                    if !list.contains(&owner) {
                        list.push(owner);
                    }
                }
            }
            known.floor = known.floor.max(floor);
            if let Some(evicted) = evicted {
                match known.evicted.as_mut() {
                    Some(filter) => filter.iter_mut().zip(evicted).for_each(|(bit, other)| *bit |= other),
                    None => known.evicted = Some(evicted),
                }
            }
        }
        records
    }

    pub fn owner(&self, sender_email: &str, keys: &OpeningKeys, aster_id: &str) -> RecordedOwner {
        let Some(record) = self.senders.get(&sender_email.trim().to_lowercase()) else {
            return if self.global_floor > 0 { RecordedOwner::Unknown } else { RecordedOwner::Absent };
        };
        let recorded = Self::recorded_owner(&record.owners, keys, aster_id);
        if recorded != RecordedOwner::Absent {
            return recorded;
        }
        let evicted = record
            .evicted
            .as_deref()
            .is_some_and(|filter| keys.shared.iter().chain(&keys.legacy).any(|key| evicted_has(filter, key)));
        if evicted || record.floor.max(self.global_floor) > 0 {
            RecordedOwner::Unknown
        } else {
            RecordedOwner::Absent
        }
    }

    fn recorded_owner(owners: &HashMap<String, Vec<String>>, keys: &OpeningKeys, aster_id: &str) -> RecordedOwner {
        let found = |list: &[String]| -> Vec<&String> {
            list.iter().filter_map(|key| owners.get(key)).flatten().collect()
        };
        let shared = found(&keys.shared);
        if !shared.is_empty() {
            return judged(&shared, aster_id);
        }
        let legacy = found(&keys.legacy);
        let first = legacy.first();
        if first.is_some_and(|first| legacy.iter().any(|owner| owner != first)) {
            return RecordedOwner::Conflicting;
        }
        judged(&legacy, aster_id)
    }
}

#[cfg(test)]
pub fn owner_digest(aster_id: &str) -> String {
    short_digest(aster_id.as_bytes())
}

#[cfg(test)]
pub fn record_value(sender_email: &str, ratchet_obj: &serde_json::Value, entry: &serde_json::Value, aster_id: &str) -> serde_json::Value {
    let keys = opening_keys(ratchet_obj, entry).unwrap();
    let mut map = serde_json::Map::new();
    map.insert(
        sender_email.to_string(),
        serde_json::json!({ "f": 0, "e": [{ "k": keys.shared[0], "m": owner_digest(aster_id), "t": 1 }] }),
    );
    serde_json::Value::Object(map)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    const IDENTITY: &str = "BLiqETxrdP2PFlpvwPuVSvfqoRFHya8dat/9oUqdMQWBgyf7hEMtDoYxfEShA2H+U0lwIyrCqoj4CCErX5yVXgk=";
    const EPHEMERAL: &str = "BIB8C3rnnSgrCetxDMkYV33qNSYbS8ORqKjMmehwBihSQW1Ab4dofX7lsudhLJ//veLqru6IPx/RLITURQ8x0iM=";
    const DH: &str = "BNU9kIWRUEgD+luuozSuyqXTa9oGC7voe/V1H6d2DG1afHo9A5TcP6aqe6Zd4YX4G2puFcBp3Ygy6cdI772alN8=";

    pub(crate) fn entry() -> (serde_json::Value, serde_json::Value) {
        (
            serde_json::json!({ "sender_identity_key": IDENTITY }),
            serde_json::json!({
                "ephemeral_key": EPHEMERAL,
                "nonce": "bm8=",
                "ciphertext": "Y3Q=",
                "header": { "dh_public": DH, "message_number": 0, "v": 2 }
            }),
        )
    }

    fn records(sender: &str, entries: serde_json::Value) -> OpeningRecords {
        OpeningRecords::from_value(Some(&serde_json::json!({ sender: { "f": 0, "e": entries } })))
    }

    #[test]
    fn opening_keys_match_what_web_shares() {
        let (ratchet, entry) = entry();
        let keys = opening_keys(&ratchet, &entry).unwrap();
        assert_eq!(keys.shared, vec!["Y0vrYEla5k+vgis5xtW6ZQ==".to_string()]);
        assert_eq!(keys.legacy, vec!["qohqUMI/RB0i0+urFvmaCQ==".to_string()]);
    }

    #[test]
    fn a_respelled_opening_keeps_its_shared_key() {
        let (ratchet, mut entry) = entry();
        entry["ephemeral_key"] = serde_json::json!(format!(" {EPHEMERAL}\n"));
        entry["header"]["message_number"] = serde_json::json!(1u64 << 32);
        let keys = opening_keys(&ratchet, &entry).unwrap();
        assert_eq!(keys.shared, vec!["Y0vrYEla5k+vgis5xtW6ZQ==".to_string()]);
        assert!(keys.legacy.contains(&"qohqUMI/RB0i0+urFvmaCQ==".to_string()));
    }

    #[test]
    fn an_unversioned_opening_also_looks_up_its_first_number() {
        let (ratchet, mut entry) = entry();
        entry["header"] = serde_json::json!({ "dh_public": DH, "message_number": 1 });
        let keys = opening_keys(&ratchet, &entry).unwrap();
        assert_eq!(keys.shared[1], "Y0vrYEla5k+vgis5xtW6ZQ==");
        let shared = records("friend@astermail.org", serde_json::json!([{ "k": "Y0vrYEla5k+vgis5xtW6ZQ==", "m": owner_digest("item-1") }]));
        assert_eq!(shared.owner("friend@astermail.org", &keys, "item-2"), RecordedOwner::Other);
    }

    #[test]
    fn a_shared_opening_names_its_owner() {
        let (ratchet, entry) = entry();
        let records = OpeningRecords::from_value(Some(&record_value("Friend@AsterMail.org", &ratchet, &entry, "item-1")));
        let keys = opening_keys(&ratchet, &entry).unwrap();
        assert_eq!(records.owner("friend@astermail.org", &keys, "item-1"), RecordedOwner::Same);
        assert_eq!(records.owner("friend@astermail.org", &keys, "item-2"), RecordedOwner::Other);
        assert_eq!(records.owner("someone@astermail.org", &keys, "item-1"), RecordedOwner::Absent);
    }

    #[test]
    fn older_shared_entries_are_still_found() {
        let (ratchet, mut entry) = entry();
        let as_sent = records("friend@astermail.org", serde_json::json!([{ "k": "qohqUMI/RB0i0+urFvmaCQ==", "m": owner_digest("item-1") }]));
        let keys = opening_keys(&ratchet, &entry).unwrap();
        assert_eq!(as_sent.owner("friend@astermail.org", &keys, "item-2"), RecordedOwner::Other);
        entry["header"]["dh_public"] = serde_json::json!(format!(" {DH}"));
        let respelled = opening_keys(&ratchet, &entry).unwrap();
        assert_eq!(as_sent.owner("friend@astermail.org", &respelled, "item-1"), RecordedOwner::Same);
    }

    #[test]
    fn older_entries_that_disagree_are_conflicting() {
        let (ratchet, mut entry) = entry();
        entry["header"]["dh_public"] = serde_json::json!(format!(" {DH}"));
        let keys = opening_keys(&ratchet, &entry).unwrap();
        let as_sent = legacy_key(IDENTITY, EPHEMERAL, "", &format!(" {DH}"), "0");
        let disagreeing = records(
            "friend@astermail.org",
            serde_json::json!([
                { "k": as_sent, "m": owner_digest("item-1") },
                { "k": "qohqUMI/RB0i0+urFvmaCQ==", "m": owner_digest("item-2") }
            ]),
        );
        assert_eq!(disagreeing.owner("friend@astermail.org", &keys, "item-1"), RecordedOwner::Conflicting);
    }

    fn evicted_filter(values: &[String]) -> String {
        let mut filter = vec![0u8; EVICTED_FILTER_BYTES];
        for value in values {
            for position in evicted_positions(value) {
                filter[position >> 3] |= 1 << (position & 7);
            }
        }
        base64::engine::general_purpose::STANDARD.encode(filter)
    }

    #[test]
    fn evicted_filter_positions_match_what_web_writes() {
        let key = "FoIl9BrnwMQZ3Z5bAQBfZw==";
        assert_eq!(evicted_positions(key).collect::<Vec<_>>(), vec![20190, 6535, 25648, 11993, 31106, 17451, 3796]);
        assert_eq!(
            evicted_positions(&evicted_pair(key, "abc")).collect::<Vec<_>>(),
            vec![29044, 17607, 6170, 27501, 16064, 4627, 25958]
        );
        assert_eq!(evicted_positions("\u{e9}").collect::<Vec<_>>(), vec![27716, 22151, 16586, 11021, 5456, 32659, 27094]);
    }

    #[test]
    fn an_evicted_opening_is_never_vouched_for() {
        let (ratchet, entry) = entry();
        let keys = opening_keys(&ratchet, &entry).unwrap();
        let key = keys.shared[0].clone();
        let filter = evicted_filter(&[key.clone(), evicted_pair(&key, &owner_digest("item-1"))]);
        let records = OpeningRecords::from_value(Some(&serde_json::json!({
            "friend@astermail.org": { "f": 0, "e": [], "x": filter }
        })));
        assert_eq!(records.owner("friend@astermail.org", &keys, "item-1"), RecordedOwner::Unknown);
        assert_eq!(records.owner("friend@astermail.org", &keys, "item-2"), RecordedOwner::Unknown);
    }

    #[test]
    fn a_full_evicted_filter_never_refuses_an_opening() {
        let (ratchet, entry) = entry();
        let keys = opening_keys(&ratchet, &entry).unwrap();
        let full = base64::engine::general_purpose::STANDARD.encode([0xffu8; EVICTED_FILTER_BYTES]);
        let records = OpeningRecords::from_value(Some(&serde_json::json!({
            "friend@astermail.org": { "f": 0, "e": [], "x": full }
        })));
        assert_eq!(records.owner("friend@astermail.org", &keys, "item-1"), RecordedOwner::Unknown);
        assert_eq!(records.owner("friend@astermail.org", &keys, "item-2"), RecordedOwner::Unknown);
        let mut own = record_value("friend@astermail.org", &ratchet, &entry, "item-1");
        own["friend@astermail.org"]["x"] = serde_json::json!(base64::engine::general_purpose::STANDARD.encode([0xffu8; EVICTED_FILTER_BYTES]));
        let exact = OpeningRecords::from_value(Some(&own));
        assert_eq!(exact.owner("friend@astermail.org", &keys, "item-1"), RecordedOwner::Same);
        assert_eq!(exact.owner("friend@astermail.org", &keys, "item-2"), RecordedOwner::Other);
    }

    #[test]
    fn an_evicted_filter_of_any_other_size_is_ignored() {
        let (ratchet, entry) = entry();
        let keys = opening_keys(&ratchet, &entry).unwrap();
        for size in [EVICTED_FILTER_BYTES - 1, EVICTED_FILTER_BYTES + 1, EVICTED_FILTER_BYTES * 256] {
            let oversized = base64::engine::general_purpose::STANDARD.encode(vec![0xffu8; size]);
            let records = OpeningRecords::from_value(Some(&serde_json::json!({
                "friend@astermail.org": { "f": 0, "e": [], "x": oversized }
            })));
            assert_eq!(records.owner("friend@astermail.org", &keys, "item-1"), RecordedOwner::Absent, "size {size}");
        }
    }

    #[test]
    fn an_evicted_filter_survives_a_second_spelling_of_the_sender() {
        let (ratchet, entry) = entry();
        let keys = opening_keys(&ratchet, &entry).unwrap();
        let key = keys.shared[0].clone();
        let records = OpeningRecords::from_value(Some(&serde_json::json!({
            "friend@astermail.org": { "f": 0, "e": [], "x": evicted_filter(std::slice::from_ref(&key)) },
            "Friend@AsterMail.org": { "f": 0, "e": [{ "k": "b3RoZXI=", "m": owner_digest("item-9"), "t": 1 }] }
        })));
        assert_eq!(records.owner("friend@astermail.org", &keys, "item-1"), RecordedOwner::Unknown);
    }

    #[test]
    fn an_opening_below_the_eviction_floor_is_unknown() {
        let (ratchet, entry) = entry();
        let keys = opening_keys(&ratchet, &entry).unwrap();
        let other = serde_json::json!([{ "k": "b3RoZXI=", "m": owner_digest("item-9"), "t": 9 }]);
        let floored = OpeningRecords::from_value(Some(&serde_json::json!({
            "friend@astermail.org": { "f": 7, "e": other }
        })));
        assert_eq!(floored.owner("friend@astermail.org", &keys, "item-1"), RecordedOwner::Unknown);
        let global = OpeningRecords::from_value(Some(&serde_json::json!({
            "*": { "f": 7, "e": [] },
            "someone@astermail.org": { "f": 0, "e": other }
        })));
        assert_eq!(global.owner("friend@astermail.org", &keys, "item-1"), RecordedOwner::Unknown);
        assert_eq!(global.owner("someone@astermail.org", &keys, "item-1"), RecordedOwner::Unknown);
        let recorded = OpeningRecords::from_value(Some(&serde_json::json!({
            "*": { "f": 7, "e": [] }
        })));
        let mut own = record_value("friend@astermail.org", &ratchet, &entry, "item-1");
        own["*"] = serde_json::json!({ "f": 7, "e": [] });
        assert_eq!(OpeningRecords::from_value(Some(&own)).owner("friend@astermail.org", &keys, "item-1"), RecordedOwner::Same);
        assert_eq!(recorded.owner("friend@astermail.org", &keys, "item-1"), RecordedOwner::Unknown);
    }

    #[test]
    fn a_malformed_evicted_filter_is_ignored() {
        let (ratchet, entry) = entry();
        let keys = opening_keys(&ratchet, &entry).unwrap();
        let records = OpeningRecords::from_value(Some(&serde_json::json!({
            "friend@astermail.org": { "f": 0, "e": [], "x": "AAAA" },
            "*": { "f": -3, "e": [] }
        })));
        assert_eq!(records.owner("friend@astermail.org", &keys, "item-1"), RecordedOwner::Absent);
    }

    #[test]
    fn malformed_records_are_ignored() {
        let (ratchet, entry) = entry();
        let keys = opening_keys(&ratchet, &entry).unwrap();
        let records = OpeningRecords::from_value(Some(&serde_json::json!({ "a@b": { "e": [1, { "k": "" }] }, "c@d": 3 })));
        assert_eq!(records.owner("a@b", &keys, "m"), RecordedOwner::Absent);
        assert_eq!(OpeningRecords::from_value(Some(&serde_json::json!([]))).owner("a@b", &keys, "m"), RecordedOwner::Absent);
    }
}
