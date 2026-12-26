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
use aster_crypto::{
    ensure_publishable_key, import_public_key, import_public_key_bytes, import_public_keys_bytes,
    PublicKey,
};
use pgp::armor::Dearmor;
use pgp::composed::{Deserializable, SignedPublicKey};
use pgp::types::Tag;
use std::io::Read;

const ADDRESS: &str = "jordan@example.com";

macro_rules! fixture {
    ($name:literal) => {
        (
            $name,
            include_str!(concat!("fixtures/key_numbers/", $name, ".asc")),
        )
    };
}

const NORMAL_SIZES: [(&str, &str); 4] = [
    fixture!("dsa_1024_160"),
    fixture!("dsa_2048_224"),
    fixture!("dsa_2048_256"),
    fixture!("dsa_3072_256"),
];

const NORMAL_REVOKED: (&str, &str) = fixture!("dsa_3072_256_revoked");

const LARGEST_VERIFIED: [(&str, &str); 2] = [fixture!("dsa_4093_256"), fixture!("dsa_4096_256")];

const TOO_LARGE_TO_VERIFY: [(&str, &str); 3] = [
    fixture!("dsa_4097_256"),
    fixture!("dsa_3089_258"),
    fixture!("dsa_4117_258"),
];

const LARGEST_READ: (&str, &str) = fixture!("dsa_16384_16384");

const TOO_LARGE_TO_READ: (&str, &str) = fixture!("dsa_16385_16385");

fn binary(armored: &str) -> Vec<u8> {
    let mut bytes = Vec::new();
    Dearmor::new(armored.as_bytes())
        .read_to_end(&mut bytes)
        .unwrap();
    bytes
}

fn every_import(armored: &str) -> [(&'static str, Option<PublicKey>); 5] {
    let bytes = binary(armored);
    let only = |keys: aster_crypto::Result<Vec<PublicKey>>| {
        keys.ok().map(|mut keys| {
            assert_eq!(keys.len(), 1);
            keys.remove(0)
        })
    };
    [
        ("armored", import_public_key(armored).ok()),
        (
            "armored bytes",
            import_public_key_bytes(armored.as_bytes()).ok(),
        ),
        ("binary", import_public_key_bytes(&bytes).ok()),
        (
            "armored list",
            only(import_public_keys_bytes(armored.as_bytes())),
        ),
        ("binary list", only(import_public_keys_bytes(&bytes))),
    ]
}

fn signature_checks(armored: &str) -> [pgp::errors::Result<()>; 3] {
    let (key, _) = SignedPublicKey::from_string(armored).unwrap();
    let primary = &key.primary_key;
    let user = &key.details.users[0];
    let subkey = &key.public_subkeys[0];
    [
        key.details.revocation_signatures[0].verify_key(primary),
        user.signatures[0].verify_certification(primary, Tag::UserId, &user.id),
        subkey.signatures[0].verify_key_binding(primary, &subkey.key),
    ]
}

fn assert_refused_for_size(name: &str, armored: &str) {
    for result in signature_checks(armored) {
        let error = format!("{:?}", result.unwrap_err());
        assert!(
            error.contains("unsupported DSA parameter size"),
            "{name}: {error}"
        );
    }
}

fn assert_accepted(name: &str, armored: &str) {
    assert!(ensure_publishable_key(armored).is_ok(), "{name}");
    for (path, key) in every_import(armored) {
        let key = key.unwrap_or_else(|| panic!("{name} {path}"));
        assert!(key.has_verified_user_id_for(ADDRESS), "{name} {path}");
        assert!(key.has_valid_encryption_key(), "{name} {path}");
    }
}

#[test]
fn normal_dsa_sizes_import_and_verify() {
    for (name, armored) in NORMAL_SIZES {
        assert_accepted(name, armored);
    }
}

#[test]
fn a_key_within_the_sizes_imports_and_verifies() {
    for (name, armored) in LARGEST_VERIFIED {
        assert_accepted(name, armored);
    }
}

#[test]
fn a_revoked_key_of_a_normal_size_imports_as_revoked() {
    let (name, armored) = NORMAL_REVOKED;

    for result in signature_checks(armored) {
        assert!(result.is_ok(), "{name}: {result:?}");
    }
    for (path, key) in every_import(armored) {
        let key = key.unwrap_or_else(|| panic!("{name} {path}"));
        assert!(!key.has_verified_user_id_for(ADDRESS), "{name} {path}");
        assert!(!key.has_valid_encryption_key(), "{name} {path}");

        for result in signature_checks(&key.to_armored().unwrap()) {
            assert!(result.is_ok(), "{name} {path}: {result:?}");
        }
    }
}

#[test]
fn a_larger_key_has_no_usable_signature_after_import() {
    for (name, armored) in TOO_LARGE_TO_VERIFY {
        for (path, key) in every_import(armored) {
            let key = key.unwrap_or_else(|| panic!("{name} {path}"));
            assert!(!key.has_verified_user_id_for(ADDRESS), "{name} {path}");
            assert!(!key.has_valid_encryption_key(), "{name} {path}");
        }
    }
}

#[test]
fn every_signature_of_a_larger_key_is_refused_for_its_size() {
    for (name, armored) in TOO_LARGE_TO_VERIFY {
        assert_refused_for_size(name, armored);
    }
}

#[test]
fn numbers_above_the_read_size_stop_every_import() {
    let (name, armored) = TOO_LARGE_TO_READ;

    assert!(ensure_publishable_key(armored).is_err(), "{name}");
    for (path, key) in every_import(armored) {
        assert!(key.is_none(), "{name} {path}");
    }
}

#[test]
fn numbers_at_the_read_size_are_read_but_not_verified() {
    let (name, armored) = LARGEST_READ;

    assert_refused_for_size(name, armored);
    for (path, key) in every_import(armored) {
        let key = key.unwrap_or_else(|| panic!("{name} {path}"));
        assert!(!key.has_verified_user_id_for(ADDRESS), "{name} {path}");
    }
}
