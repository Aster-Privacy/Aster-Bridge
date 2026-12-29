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
use std::sync::{Mutex, MutexGuard};
use std::time::Instant;

use aster_bridge_core::auth::session::Session;
use aster_bridge_core::crypto::derived_key_cache::kept_keys;
use aster_bridge_core::crypto::envelope::{
    decrypt_envelope, encrypt_pbkdf2_envelope, forget_storage_envelope_keys,
    pbkdf2_envelope_nonce_marker,
};

static CACHE_IN_USE: Mutex<()> = Mutex::new(());

fn empty_cache() -> MutexGuard<'static, ()> {
    let turn = CACHE_IN_USE.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    forget_storage_envelope_keys();
    turn
}

fn signed_in() -> Session {
    let session = session();
    session.use_only_its_storage_keys();
    session
}

fn read(data: &str, passphrase: &[u8]) -> Option<String> {
    decrypt_envelope(data, Some(&pbkdf2_envelope_nonce_marker()), passphrase, None, &[]).ok()
}

fn session() -> Session {
    Session {
        data_kek: None,
        user_id: Default::default(),
        username: String::new(),
        email: String::new(),
        access_token: String::new().into(),
        refresh_token: None,
        vault_passphrase: b"vault-pass".to_vec(),
        identity_key: None,
        ratchet_identity_public: None,
        ratchet_keys: Vec::new(),
        inbound_keys: Vec::new(),
        send_identities: Vec::new(),
        default_sender_id: None,
        account_keys: Vec::new(),
        previous_keys: Default::default(),
        ratchet_recovery: Default::default(),
        external_pgp_key: None,
    }
}

#[test]
fn a_second_read_reuses_the_derived_key() {
    let _turn = empty_cache();
    let _live = signed_in();
    let data = encrypt_pbkdf2_envelope("body", b"vault-pass").unwrap();
    assert_eq!(kept_keys(), 0);

    let started = Instant::now();
    assert_eq!(read(&data, b"vault-pass").as_deref(), Some("body"));
    let first = started.elapsed();
    assert_eq!(kept_keys(), 1);

    let started = Instant::now();
    for _ in 0..20 {
        assert_eq!(read(&data, b"vault-pass").as_deref(), Some("body"));
    }
    let later = started.elapsed() / 20;
    assert_eq!(kept_keys(), 1);
    println!("first read {first:?}, later reads {later:?} each");
    assert!(later * 10 < first);
}

#[test]
fn another_passphrase_never_reuses_a_kept_key() {
    let _turn = empty_cache();
    let _live = signed_in();
    let data = encrypt_pbkdf2_envelope("body", b"vault-pass").unwrap();
    assert!(read(&data, b"vault-pass").is_some());

    assert!(read(&data, b"other-pass").is_none());
    assert_eq!(kept_keys(), 1);
}

#[test]
fn signing_out_or_changing_account_forgets_the_derived_keys() {
    let _turn = empty_cache();
    let _live = signed_in();
    let data = encrypt_pbkdf2_envelope("body", b"vault-pass").unwrap();
    assert!(read(&data, b"vault-pass").is_some());
    assert_eq!(kept_keys(), 1);

    forget_storage_envelope_keys();
    assert_eq!(kept_keys(), 0);
}

#[test]
fn ending_a_session_after_a_password_change_forgets_the_derived_keys() {
    let _turn = empty_cache();
    let before_change = signed_in();
    let data = encrypt_pbkdf2_envelope("body", &before_change.vault_passphrase).unwrap();
    assert!(read(&data, &before_change.vault_passphrase).is_some());
    assert_eq!(kept_keys(), 1);

    drop(before_change);
    assert_eq!(kept_keys(), 0);
}

#[test]
fn a_batch_still_running_after_sign_out_keeps_no_keys() {
    let _turn = empty_cache();
    let _live = signed_in();
    let first = encrypt_pbkdf2_envelope("first", b"vault-pass").unwrap();
    let second = encrypt_pbkdf2_envelope("second", b"vault-pass").unwrap();
    assert_eq!(read(&first, b"vault-pass").as_deref(), Some("first"));
    assert_eq!(kept_keys(), 1);

    forget_storage_envelope_keys();

    assert_eq!(read(&second, b"vault-pass").as_deref(), Some("second"));
    assert_eq!(kept_keys(), 0);
}

#[test]
fn dropping_a_replaced_session_leaves_the_installed_one_keeping_keys() {
    let _turn = empty_cache();
    let replaced = signed_in();
    let installed = signed_in();
    let data = encrypt_pbkdf2_envelope("body", b"vault-pass").unwrap();

    drop(replaced);

    assert_eq!(read(&data, b"vault-pass").as_deref(), Some("body"));
    assert_eq!(kept_keys(), 1);
    drop(installed);
    assert_eq!(kept_keys(), 0);
}
