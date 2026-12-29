//
// Aster Communications Inc.
//
// Copyright (c) 2026 Aster Communications Inc.
//
// This file is part of this project.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU Affero General Public License for more details.
//
// You should have received a copy of the GNU Affero General Public License
// along with this program. If not, see <https://www.gnu.org/licenses/>.
//
use std::collections::{BTreeMap, HashMap};
use std::sync::{Mutex, MutexGuard};

use sha2::{Digest, Sha256};
use uuid::Uuid;
use zeroize::Zeroizing;

const MAX_KEPT_KEYS: usize = 4096;
const BINDING_DOMAIN: &[u8] = b"aster-bridge-derived-key";

static CACHE: Mutex<KeyCache> = Mutex::new(KeyCache::new(MAX_KEPT_KEYS));

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct Slot {
    salt: [u8; 16],
    binding: [u8; 32],
}

impl Slot {
    pub(crate) fn new(salt: &[u8], owner: Option<Uuid>, passphrase: &[u8]) -> Option<Self> {
        let mut hasher = Sha256::new();
        hasher.update(BINDING_DOMAIN);
        hasher.update(owner.unwrap_or_else(Uuid::nil).as_bytes());
        hasher.update(passphrase);
        Some(Self {
            salt: salt.try_into().ok()?,
            binding: hasher.finalize().into(),
        })
    }
}

struct Entry {
    key: Zeroizing<Vec<u8>>,
    used: u64,
}

struct KeyCache {
    capacity: usize,
    entries: Option<HashMap<Slot, Entry>>,
    order: BTreeMap<u64, Slot>,
    clock: u64,
    generation: u64,
}

impl KeyCache {
    const fn new(capacity: usize) -> Self {
        Self {
            capacity,
            entries: None,
            order: BTreeMap::new(),
            clock: 0,
            generation: 0,
        }
    }

    fn get(&mut self, slot: &Slot) -> Option<Zeroizing<[u8; 32]>> {
        let entry = self.entries.as_mut()?.get_mut(slot)?;
        let mut key = Zeroizing::new([0u8; 32]);
        key.copy_from_slice(&entry.key);
        self.clock += 1;
        self.order.remove(&entry.used);
        entry.used = self.clock;
        self.order.insert(self.clock, *slot);
        Some(key)
    }

    fn insert(&mut self, slot: Slot, key: &[u8; 32], generation: u64) {
        if generation != self.generation || self.capacity == 0 {
            return;
        }
        let entries = self.entries.get_or_insert_with(HashMap::new);
        if let Some(previous) = entries.remove(&slot) {
            self.order.remove(&previous.used);
        }
        while entries.len() >= self.capacity {
            let Some((_, oldest)) = self.order.pop_first() else {
                break;
            };
            entries.remove(&oldest);
        }
        self.clock += 1;
        self.order.insert(self.clock, slot);
        entries.insert(
            slot,
            Entry {
                key: Zeroizing::new(key.to_vec()),
                used: self.clock,
            },
        );
    }

    fn clear(&mut self) {
        self.generation += 1;
        self.entries = None;
        self.order.clear();
    }

    fn len(&self) -> usize {
        self.entries.as_ref().map_or(0, HashMap::len)
    }
}

fn cache() -> MutexGuard<'static, KeyCache> {
    CACHE.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

pub(crate) fn lookup(slot: &Slot) -> (Option<Zeroizing<[u8; 32]>>, u64) {
    let mut cache = cache();
    (cache.get(slot), cache.generation)
}

pub(crate) fn keep(slot: Slot, key: &[u8; 32], generation: u64) {
    cache().insert(slot, key, generation);
}

pub fn clear() {
    cache().clear();
}

pub fn kept_keys() -> usize {
    cache().len()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn slot(salt: u8, passphrase: &[u8]) -> Slot {
        Slot::new(&[salt; 16], None, passphrase).unwrap()
    }

    #[test]
    fn a_kept_key_is_returned_only_for_its_salt_passphrase_and_account() {
        let mut cache = KeyCache::new(8);
        cache.insert(slot(1, b"one"), &[7; 32], 0);

        assert_eq!(*cache.get(&slot(1, b"one")).unwrap(), [7; 32]);
        assert!(cache.get(&slot(2, b"one")).is_none());
        assert!(cache.get(&slot(1, b"two")).is_none());
        let account = Slot::new(&[1; 16], Some(Uuid::from_bytes([3; 16])), b"one").unwrap();
        assert!(cache.get(&account).is_none());
    }

    #[test]
    fn the_key_used_longest_ago_leaves_first() {
        let mut cache = KeyCache::new(2);
        cache.insert(slot(1, b"p"), &[1; 32], 0);
        cache.insert(slot(2, b"p"), &[2; 32], 0);
        assert!(cache.get(&slot(1, b"p")).is_some());
        cache.insert(slot(3, b"p"), &[3; 32], 0);

        assert_eq!(cache.len(), 2);
        assert!(cache.get(&slot(1, b"p")).is_some());
        assert!(cache.get(&slot(2, b"p")).is_none());
        assert!(cache.get(&slot(3, b"p")).is_some());
    }

    #[test]
    fn a_key_derived_before_a_clear_is_not_kept() {
        let mut cache = KeyCache::new(2);
        let before = cache.generation;
        cache.clear();
        cache.insert(slot(1, b"p"), &[1; 32], before);
        assert_eq!(cache.len(), 0);
    }
}
