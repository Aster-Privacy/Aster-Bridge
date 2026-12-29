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

use hmac::{Hmac, Mac};
use rand_core::{OsRng, RngCore};
use sha2::Sha256;
use uuid::Uuid;
use zeroize::Zeroizing;

const MAX_KEPT_KEYS: usize = 4096;
const SLOT_DOMAIN: &[u8] = b"aster-bridge-derived-key";
const OPEN_DOMAIN: &[u8] = b"aster-bridge-derived-key-owner";

static CACHE: Mutex<KeyCache> = Mutex::new(KeyCache::new(MAX_KEPT_KEYS));

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct Slot {
    salt: [u8; 16],
    binding: [u8; 32],
}

#[derive(Clone, Copy)]
pub(crate) struct Ticket {
    slot: Slot,
    generation: u64,
}

struct Entry {
    key: Zeroizing<Vec<u8>>,
    used: u64,
}

struct KeyCache {
    capacity: usize,
    binding_key: Option<Zeroizing<[u8; 32]>>,
    open_for: Option<[u8; 32]>,
    owner: usize,
    entries: Option<HashMap<Slot, Entry>>,
    order: BTreeMap<u64, Slot>,
    clock: u64,
    generation: u64,
}

impl KeyCache {
    const fn new(capacity: usize) -> Self {
        Self {
            capacity,
            binding_key: None,
            open_for: None,
            owner: 0,
            entries: None,
            order: BTreeMap::new(),
            clock: 0,
            generation: 0,
        }
    }

    fn bind(&mut self, domain: &[u8], account: Uuid, passphrase: &[u8]) -> Option<[u8; 32]> {
        let binding_key = self.binding_key.get_or_insert_with(|| {
            let mut fresh = Zeroizing::new([0u8; 32]);
            OsRng.fill_bytes(fresh.as_mut_slice());
            fresh
        });
        let mut mac = Hmac::<Sha256>::new_from_slice(binding_key.as_slice()).ok()?;
        mac.update(domain);
        mac.update(account.as_bytes());
        mac.update(passphrase);
        Some(mac.finalize().into_bytes().into())
    }

    fn is_open_for(&mut self, passphrase: &[u8]) -> bool {
        self.open_for.is_some() && self.bind(OPEN_DOMAIN, Uuid::nil(), passphrase) == self.open_for
    }

    fn open(&mut self, passphrase: &[u8]) {
        if !self.is_open_for(passphrase) {
            self.clear();
            self.open_for = self.bind(OPEN_DOMAIN, Uuid::nil(), passphrase);
        }
        self.owner = passphrase.as_ptr() as usize;
    }

    fn close_owned_by(&mut self, passphrase: &[u8]) {
        if self.open_for.is_some() && self.owner == passphrase.as_ptr() as usize {
            self.clear();
        }
    }

    fn ticket(&mut self, salt: &[u8], owner: Option<Uuid>, passphrase: &[u8]) -> Option<Ticket> {
        if !self.is_open_for(passphrase) {
            return None;
        }
        let slot = Slot {
            salt: salt.try_into().ok()?,
            binding: self.bind(SLOT_DOMAIN, owner.unwrap_or_else(Uuid::nil), passphrase)?,
        };
        Some(Ticket {
            slot,
            generation: self.generation,
        })
    }

    fn get(&mut self, ticket: &Ticket) -> Option<Zeroizing<[u8; 32]>> {
        let entry = self.entries.as_mut()?.get_mut(&ticket.slot)?;
        let mut key = Zeroizing::new([0u8; 32]);
        key.copy_from_slice(&entry.key);
        self.clock += 1;
        self.order.remove(&entry.used);
        entry.used = self.clock;
        self.order.insert(self.clock, ticket.slot);
        Some(key)
    }

    fn insert(&mut self, ticket: Ticket, key: &[u8; 32]) {
        if ticket.generation != self.generation || self.capacity == 0 {
            return;
        }
        let entries = self.entries.get_or_insert_with(HashMap::new);
        if let Some(previous) = entries.remove(&ticket.slot) {
            self.order.remove(&previous.used);
        }
        while entries.len() >= self.capacity {
            let Some((_, oldest)) = self.order.pop_first() else {
                break;
            };
            entries.remove(&oldest);
        }
        self.clock += 1;
        self.order.insert(self.clock, ticket.slot);
        entries.insert(
            ticket.slot,
            Entry {
                key: Zeroizing::new(key.to_vec()),
                used: self.clock,
            },
        );
    }

    fn clear(&mut self) {
        self.generation += 1;
        self.binding_key = None;
        self.open_for = None;
        self.owner = 0;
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

pub(crate) fn lookup(
    salt: &[u8],
    owner: Option<Uuid>,
    passphrase: &[u8],
) -> (Option<Zeroizing<[u8; 32]>>, Option<Ticket>) {
    let mut cache = cache();
    let ticket = cache.ticket(salt, owner, passphrase);
    let kept = ticket.as_ref().and_then(|ticket| cache.get(ticket));
    (kept, ticket)
}

pub(crate) fn keep(ticket: Ticket, key: &[u8; 32]) {
    cache().insert(ticket, key);
}

pub(crate) fn open(passphrase: &[u8]) {
    cache().open(passphrase);
}

pub(crate) fn close_owned_by(passphrase: &[u8]) {
    cache().close_owned_by(passphrase);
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

    type Salt = [u8; 16];

    fn salt() -> Salt {
        rand::random()
    }

    fn secret() -> Vec<u8> {
        rand::random::<[u8; 32]>().to_vec()
    }

    fn opened(capacity: usize, passphrase: &[u8]) -> KeyCache {
        let mut cache = KeyCache::new(capacity);
        cache.open(passphrase);
        cache
    }

    fn put(cache: &mut KeyCache, salt: &Salt, passphrase: &[u8]) {
        let ticket = cache.ticket(salt, None, passphrase).unwrap();
        cache.insert(ticket, &rand::random());
    }

    fn holds(cache: &mut KeyCache, salt: &Salt, passphrase: &[u8]) -> bool {
        let ticket = cache.ticket(salt, None, passphrase).unwrap();
        cache.get(&ticket).is_some()
    }

    #[test]
    fn a_kept_key_is_returned_only_for_its_salt_passphrase_and_account() {
        let (pass, first, second) = (secret(), salt(), salt());
        let mut cache = opened(8, &pass);
        put(&mut cache, &first, &pass);

        assert!(holds(&mut cache, &first, &pass));
        assert!(!holds(&mut cache, &second, &pass));
        assert!(cache.ticket(&first, None, &secret()).is_none());
        let account = cache.ticket(&first, Some(Uuid::new_v4()), &pass).unwrap();
        assert!(cache.get(&account).is_none());
    }

    #[test]
    fn the_key_used_longest_ago_leaves_first() {
        let (pass, first, second, third) = (secret(), salt(), salt(), salt());
        let mut cache = opened(2, &pass);
        put(&mut cache, &first, &pass);
        put(&mut cache, &second, &pass);
        assert!(holds(&mut cache, &first, &pass));
        put(&mut cache, &third, &pass);

        assert_eq!(cache.len(), 2);
        assert!(holds(&mut cache, &first, &pass));
        assert!(!holds(&mut cache, &second, &pass));
        assert!(holds(&mut cache, &third, &pass));
    }

    #[test]
    fn a_key_derived_before_a_clear_is_not_kept() {
        let pass = secret();
        let mut cache = opened(2, &pass);
        let before = cache.ticket(&salt(), None, &pass).unwrap();
        cache.clear();
        cache.open(&pass);
        cache.insert(before, &rand::random());
        assert_eq!(cache.len(), 0);
    }

    #[test]
    fn a_clear_changes_how_the_passphrase_is_bound() {
        let (pass, first) = (secret(), salt());
        let mut cache = opened(2, &pass);
        let before = cache.ticket(&first, None, &pass).unwrap().slot.binding;
        cache.clear();
        assert!(cache.ticket(&first, None, &pass).is_none());
        cache.open(&pass);
        assert_ne!(cache.ticket(&first, None, &pass).unwrap().slot.binding, before);
    }

    #[test]
    fn opening_for_another_passphrase_drops_what_was_kept() {
        let (pass, other, first) = (secret(), secret(), salt());
        let mut cache = opened(2, &pass);
        put(&mut cache, &first, &pass);
        cache.open(&pass);
        assert_eq!(cache.len(), 1);
        cache.open(&other);
        assert_eq!(cache.len(), 0);
        assert!(cache.ticket(&first, None, &pass).is_none());
    }

    #[test]
    fn only_the_latest_owner_closes_the_cache() {
        let pass = secret();
        let (earlier, latest) = (pass.clone(), pass.clone());
        let mut cache = opened(2, &earlier);
        cache.open(&latest);
        put(&mut cache, &salt(), &pass);

        cache.close_owned_by(&earlier);
        assert_eq!(cache.len(), 1);
        cache.close_owned_by(&latest);
        assert_eq!(cache.len(), 0);
    }
}
