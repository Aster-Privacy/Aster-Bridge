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

use super::*;
use crate::crypto::ratchet::{ecdh_p256, hkdf_sha256, serialize_bound_header_ad, RATCHET_HEADER_VERSION_BOUND};
use crate::crypto::ratchet_recovery::{LaneCandidate, RecoveryMaterial};
use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use ml_kem::kem::Encapsulate;
use ml_kem::{EncodedSizeUser, KemCore, MlKem768};
use p256::elliptic_curve::sec1::ToSec1Point;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

const SENDER: &str = "bob@astermail.org";
const OWNER: &str = "me@astermail.org";
const BODY_NONCE: [u8; 12] = [3u8; 12];
const SENT_AT: u64 = 1_798_000_000;
const LANE_KEY_ID: u32 = 7;
const NOT_AFTER: u64 = 4_000_000_000;

struct Party {
    secret: p256::SecretKey,
    public: String,
}

fn party(seed: u8) -> Party {
    let secret = p256::SecretKey::from_slice(&[seed; 32]).unwrap();
    let public = STANDARD.encode(secret.public_key().to_sec1_point(false).as_bytes());
    Party { secret, public }
}

fn point(secret: &p256::SecretKey) -> Vec<u8> {
    secret.public_key().to_sec1_point(false).as_bytes().to_vec()
}

fn framed(parts: &[&str]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    for part in parts {
        hasher.update((part.len() as u32).to_be_bytes());
        hasher.update(part.as_bytes());
    }
    hasher.finalize().into()
}

fn derive(label: &str, secrets: &[&[u8]], info: &[u8]) -> Vec<u8> {
    hkdf_sha256(&secrets.concat(), &Sha256::digest(label.as_bytes()), info, 32).unwrap()
}

fn seal(key: &[u8], nonce: &[u8; 12], plaintext: &[u8], aad: &[u8]) -> Vec<u8> {
    Aes256Gcm::new_from_slice(key)
        .unwrap()
        .encrypt(Nonce::from_slice(nonce), Payload { msg: plaintext, aad })
        .unwrap()
}

fn recipient_entry(message_key: &[u8; 32], text: &str) -> Value {
    let binding = [9u8; 32];
    let dh_public = [4u8; 65];
    let aad = serialize_bound_header_ad(RATCHET_HEADER_VERSION_BOUND, &binding, &dh_public, 2, 5);
    let commitment = crate::crypto::key_commitment::derive_key_commitment(message_key).unwrap();
    json!({
        "header": {
            "v": RATCHET_HEADER_VERSION_BOUND,
            "sb": STANDARD.encode(binding),
            "dh_public": STANDARD.encode(dh_public),
            "previous_chain_length": 2,
            "message_number": 5,
        },
        "kc": STANDARD.encode(commitment.as_slice()),
        "ciphertext": STANDARD.encode(seal(message_key, &BODY_NONCE, text.as_bytes(), &aad)),
        "nonce": STANDARD.encode(BODY_NONCE),
    })
}

fn transcript(entry: &Value) -> Vec<String> {
    vec![
        entry["header"]["dh_public"].as_str().unwrap().to_string(),
        "2".to_string(),
        "5".to_string(),
        entry["nonce"].as_str().unwrap().to_string(),
        SENT_AT.to_string(),
    ]
}

fn keyed_copy(sender: &Party, owner: &Party, text: &str) -> (Value, Value) {
    let message_key = [5u8; 32];
    let mut entry = recipient_entry(&message_key, text);
    let lane_secret = party(0x31);
    let (decap, encap) = MlKem768::generate(&mut rand_core::OsRng);
    let pq_public = encap.as_bytes().to_vec();

    let mut record = b"aster.ratchet.lane-key.v2\0".to_vec();
    record.extend_from_slice(&LANE_KEY_ID.to_be_bytes());
    record.extend_from_slice(&NOT_AFTER.to_be_bytes());
    for field in [point(&owner.secret), point(&lane_secret.secret), pq_public.clone()] {
        record.extend_from_slice(&(field.len() as u16).to_be_bytes());
        record.extend_from_slice(&field);
    }
    let digest = Sha256::digest(&record);
    let storage_key = derive(
        "aster.ratchet.lane-key.storage.v2",
        &[owner.secret.to_bytes().as_slice()],
        &digest,
    );
    let storage_nonce = [6u8; 12];
    let mut private = lane_secret.secret.to_bytes().to_vec();
    private.extend_from_slice(&decap.as_bytes());
    let mut sealed_private = storage_nonce.to_vec();
    sealed_private.extend(seal(&storage_key, &storage_nonce, &private, &digest));
    record.extend_from_slice(&[0u8; 64]);

    let ephemeral = party(0x32);
    let (kem_ct, pq_secret) = encap.encapsulate(&mut rand_core::OsRng).unwrap();
    let epk = STANDARD.encode(point(&ephemeral.secret));
    let kem_ct = STANDARD.encode(kem_ct.as_slice());
    let conversation = crate::crypto::ratchet_recovery::conversation_id(OWNER, SENDER);
    let sent = transcript(&entry);
    let ec_public = STANDARD.encode(point(&lane_secret.secret));
    let pq_public = STANDARD.encode(&pq_public);
    let lane_key_id = LANE_KEY_ID.to_string();
    let mut parts = vec![
        "aster.ratchet.recovery.lane.v2",
        conversation.as_str(),
        sender.public.as_str(),
        owner.public.as_str(),
        lane_key_id.as_str(),
        ec_public.as_str(),
        pq_public.as_str(),
        epk.as_str(),
        kem_ct.as_str(),
    ];
    parts.extend(sent.iter().map(String::as_str));
    let info = framed(&parts);
    let dh = ecdh_p256(&ephemeral.secret.to_bytes(), &point(&lane_secret.secret)).unwrap();
    let identity = ecdh_p256(&sender.secret.to_bytes(), &point(&owner.secret)).unwrap();
    let key = derive(
        "aster.ratchet.recovery.lane.v2",
        &[&dh, &identity, pq_secret.as_slice()],
        &info,
    );
    let lane_nonce = [8u8; 12];
    entry["recovery"] = json!({
        "v": 2,
        "lk": LANE_KEY_ID,
        "epk": epk,
        "kem_ct": kem_ct,
        "rid": owner.public,
        "sct": STANDARD.encode(seal(&key, &lane_nonce, STANDARD.encode(message_key).as_bytes(), &info)),
        "snonce": STANDARD.encode(lane_nonce),
        "t": SENT_AT,
    });
    let row = json!({
        "record": STANDARD.encode(record),
        "sealed_private": STANDARD.encode(sealed_private),
    });
    (entry, row)
}

fn proof_lane(sender: &Party, owner: &Party, entry: &Value, message_key: &[u8; 32], with_transcript: bool) -> Value {
    let ephemeral = party(0x33);
    let epk = STANDARD.encode(point(&ephemeral.secret));
    let conversation = crate::crypto::ratchet_recovery::conversation_id(OWNER, SENDER);
    let sent = transcript(entry);
    let mut parts = vec![
        "aster.ratchet.recovery.lane.sender.v1",
        conversation.as_str(),
        sender.public.as_str(),
        owner.public.as_str(),
        "",
        epk.as_str(),
        "",
    ];
    if with_transcript {
        parts.extend(sent.iter().map(String::as_str));
    }
    let info = framed(&parts);
    let dh = ecdh_p256(&ephemeral.secret.to_bytes(), &point(&owner.secret)).unwrap();
    let identity = ecdh_p256(&sender.secret.to_bytes(), &point(&owner.secret)).unwrap();
    let key = derive("aster.ratchet.recovery.lane.sender.v1", &[&dh, &identity], &info);
    let lane_nonce = [8u8; 12];
    json!({
        "v": 1,
        "epk": epk,
        "rid": owner.public,
        "sct": STANDARD.encode(seal(&key, &lane_nonce, STANDARD.encode(message_key).as_bytes(), &info)),
        "snonce": STANDARD.encode(lane_nonce),
        "t": SENT_AT,
    })
}

fn message(sender: &Party, entry: Value) -> (MailItem, p256::SecretKey) {
    let ratchet = json!({
        "type": "double_ratchet_v2",
        "sender_identity_key": sender.public,
        "recipients": {OWNER: entry},
    });
    let envelope = json!({"from": SENDER, "subject": "s", "body_text": ratchet.to_string()});
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let id = format!("copy-item-{}", NEXT.fetch_add(1, Ordering::SeqCst));
    let inbound = party(0x25).secret;
    (inbound_item(&id, &envelope, &inbound), inbound)
}

fn material(owner: &Party) -> RecoveryMaterial {
    let mut recovery = RecoveryMaterial::default();
    recovery.lane_candidates = vec![LaneCandidate {
        identity_secret_d: owner.secret.to_bytes().to_vec(),
        identity_public: owner.public.clone(),
        pq_decap_key: None,
        pq_identity_public: String::new(),
        address_form: None,
    }];
    recovery
}

type Shelf = Arc<std::sync::Mutex<(std::collections::HashMap<String, Value>, bool)>>;

async fn server(owner: &Party, rows: Vec<Value>, item: &MailItem, failures: usize) -> (ApiClient, Arc<AtomicUsize>) {
    escrow_server(owner, rows, item, failures, Default::default()).await
}

async fn escrow_server(
    owner: &Party,
    rows: Vec<Value>,
    item: &MailItem,
    failures: usize,
    shelf: Shelf,
) -> (ApiClient, Arc<AtomicUsize>) {
    use axum::extract::Query;
    use axum::http::StatusCode;
    use axum::response::IntoResponse;
    use axum::{routing::get, Json, Router};

    let hits = Arc::new(AtomicUsize::new(0));
    let served = hits.clone();
    let identity = owner.public.clone();
    let stored = json!({
        "id": item.id,
        "item_type": item.item_type,
        "encrypted_envelope": item.encrypted_envelope,
        "envelope_nonce": item.envelope_nonce,
        "folder_token": item.folder_token,
        "is_external": false,
        "created_at": item.created_at,
    });
    let published = party(0x11).public;
    let current = json!({"user_id": "u", "kem_identity_key": published, "signed_prekey": "spk"});
    let history = json!({
        "user_id": "u",
        "entries": [history_entry(&published, Some("2020-01-01T00:00:00Z"), None)],
        "history_complete": true,
    });
    let app = Router::new()
        .route(
            "/crypto/v1/ratchet/identity/:username",
            get(move || {
                let current = current.clone();
                async move { Json(current) }
            }),
        )
        .route(
            "/crypto/v1/ratchet/prekey-bundle/:username/history",
            get(move || {
                let history = history.clone();
                async move { Json(history) }
            }),
        )
        .route(
            "/crypto/v1/ratchet/lane-key/own",
            get(move |Query(query): Query<std::collections::HashMap<String, String>>| {
                let attempt = served.fetch_add(1, Ordering::SeqCst);
                let keys = if query.get("identity") == Some(&identity) { rows.clone() } else { Vec::new() };
                async move {
                    if attempt < failures {
                        StatusCode::SERVICE_UNAVAILABLE.into_response()
                    } else {
                        Json(json!({ "keys": keys })).into_response()
                    }
                }
            }),
        )
        .route(
            "/crypto/v1/ratchet/plaintext/:key",
            get(move |axum::extract::Path(key): axum::extract::Path<String>| {
                let (entry, escrow_down) = {
                    let shelf = shelf.lock().unwrap();
                    (shelf.0.get(&key).cloned(), shelf.1)
                };
                async move {
                    match entry {
                        _ if escrow_down => StatusCode::SERVICE_UNAVAILABLE.into_response(),
                        Some(entry) => Json(entry).into_response(),
                        None => StatusCode::NOT_FOUND.into_response(),
                    }
                }
            }),
        )
        .route(
            "/bridge/v1/messages/:id",
            get(move || {
                let stored = stored.clone();
                async move { Json(stored) }
            }),
        );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (ApiClient::new_with_base_url(&format!("http://127.0.0.1:{}", port)), hits)
}

fn context<'a>(
    client: &'a ApiClient,
    db: &'a Database,
    recovery: &'a RecoveryMaterial,
    inbound_keys: &'a [crate::crypto::inbound::InboundKeyCandidate],
) -> InternalDecryptContext<'a> {
    InternalDecryptContext {
        aliases: &[],
        our_email: OWNER,
        passphrase: b"pass",
        identity_key: IK,
        previous_keys: &[],
        ratchet_keys: &[],
        inbound_keys,
        recovery,
        sync_keys: &[],
        escrow_keys: &[],
        client,
        access_token: "tok",
        db,
        account_id: "account-1",
    }
}

#[tokio::test]
async fn a_keyed_copy_opens_and_stays_flagged() {
    let (sender, owner) = (party(0x11), party(0x12));
    let (entry, row) = keyed_copy(&sender, &owner, "keyed body");
    let (item, inbound) = message(&sender, entry);
    let (client, _) = server(&owner, vec![row], &item, 0).await;
    let (_dir, db) = temp_db();
    let (recovery, inbound_keys) = (material(&owner), [inbound_candidate(&inbound)]);

    let opened = try_decrypt_internal_mail(&item, &context(&client, &db, &recovery, &inbound_keys)).await;

    let bundle = opened.expect("keyed copy opens");
    assert_eq!(bundle.body, "keyed body");
    assert!(bundle.sender_unverified);
}

#[tokio::test]
async fn a_sealed_message_opens_after_the_lane_key_becomes_readable() {
    let (sender, owner) = (party(0x11), party(0x12));
    let (entry, row) = keyed_copy(&sender, &owner, "keyed body");
    let (item, inbound) = message(&sender, entry);
    let (client, _) = server(&owner, vec![row], &item, 1).await;
    let (_dir, db) = temp_db();
    let (recovery, inbound_keys) = (material(&owner), [inbound_candidate(&inbound)]);
    assert!(cache_mail_item(&db, "inbox", &item, b"pass", IK, &[], &inbound_keys).was_new);
    let ctx = context(&client, &db, &recovery, &inbound_keys);
    clear_sealed_retry(&item.id);

    assert!(retry_sealed_messages(&db, &ctx).await.is_empty());
    assert_eq!(sealed_ids(&db), vec![item.id.clone()]);
    clear_sealed_retry(&item.id);

    assert_eq!(retry_sealed_messages(&db, &ctx).await, vec![item.id.clone()]);
    assert!(sealed_ids(&db).is_empty());
    assert!(crate::message_render::sender_unverified(&cached_meta(&db, &item.id)));
}

#[tokio::test]
async fn an_opened_lane_key_is_reused_only_within_its_session() {
    let (sender, owner) = (party(0x11), party(0x12));
    let (entry, row) = keyed_copy(&sender, &owner, "keyed body");
    let (item, inbound) = message(&sender, entry);
    let (client, hits) = server(&owner, vec![row], &item, 0).await;
    let (_dir, db) = temp_db();
    let inbound_keys = [inbound_candidate(&inbound)];
    let recovery = material(&owner);
    let per_sync = recovery.clone();

    assert!(try_decrypt_internal_mail(&item, &context(&client, &db, &recovery, &inbound_keys)).await.is_some());
    assert!(try_decrypt_internal_mail(&item, &context(&client, &db, &per_sync, &inbound_keys)).await.is_some());
    assert_eq!(hits.load(Ordering::SeqCst), 1);

    let next_session = material(&owner);
    assert!(try_decrypt_internal_mail(&item, &context(&client, &db, &next_session, &inbound_keys)).await.is_some());
    assert_eq!(hits.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn a_message_whose_lane_key_was_removed_stays_sealed() {
    let (sender, owner) = (party(0x11), party(0x12));
    let (entry, _) = keyed_copy(&sender, &owner, "keyed body");
    let (item, inbound) = message(&sender, entry);
    let (client, _) = server(&owner, Vec::new(), &item, 0).await;
    let (_dir, db) = temp_db();
    let (recovery, inbound_keys) = (material(&owner), [inbound_candidate(&inbound)]);

    assert!(try_decrypt_internal_mail(&item, &context(&client, &db, &recovery, &inbound_keys)).await.is_none());
}

#[tokio::test]
async fn an_altered_keyed_copy_stays_sealed() {
    let (sender, owner) = (party(0x11), party(0x12));
    let (entry, row) = keyed_copy(&sender, &owner, "keyed body");
    let mut later = entry.clone();
    later["recovery"]["t"] = json!(SENT_AT + 1);
    let mut renumbered = entry.clone();
    renumbered["header"]["message_number"] = json!(6);
    let mut other_key = entry.clone();
    other_key["recovery"]["lk"] = json!(LANE_KEY_ID + 1);

    for (name, changed, claimed) in [
        ("send time", later, &sender),
        ("header", renumbered, &sender),
        ("lane key id", other_key, &sender),
        ("sender key", entry, &owner),
    ] {
        let (item, inbound) = message(claimed, changed);
        let (client, _) = server(&owner, vec![row.clone()], &item, 0).await;
        let (_dir, db) = temp_db();
        let (recovery, inbound_keys) = (material(&owner), [inbound_candidate(&inbound)]);
        let opened = try_decrypt_internal_mail(&item, &context(&client, &db, &recovery, &inbound_keys)).await;
        assert!(opened.is_none(), "{name}");
    }
}

#[tokio::test]
async fn a_sender_proof_copy_opens_and_stays_flagged() {
    let (sender, owner) = (party(0x11), party(0x12));
    for with_transcript in [true, false] {
        let message_key = [5u8; 32];
        let mut entry = recipient_entry(&message_key, "proof body");
        entry["recovery"] = proof_lane(&sender, &owner, &entry, &message_key, with_transcript);
        let (item, inbound) = message(&sender, entry);
        let (client, _) = server(&owner, Vec::new(), &item, 0).await;
        let (_dir, db) = temp_db();
        let (recovery, inbound_keys) = (material(&owner), [inbound_candidate(&inbound)]);

        let opened = try_decrypt_internal_mail(&item, &context(&client, &db, &recovery, &inbound_keys)).await;

        let bundle = opened.expect("sender proof copy opens");
        assert_eq!(bundle.body, "proof body");
        assert!(bundle.sender_unverified);
    }
}

#[tokio::test]
async fn copies_that_disagree_stay_sealed() {
    let (sender, owner) = (party(0x11), party(0x12));
    let conversation = crate::crypto::ratchet_recovery::conversation_id(OWNER, SENDER);
    let mut entry = crate::crypto::ratchet_recovery::seal_lane_recipient_for_tests(
        &owner.public,
        &conversation,
        &sender.public,
        "lane body",
    );
    let proof = proof_lane(&sender, &owner, &entry, &[6u8; 32], true);
    entry["recovery"]["sct"] = proof["sct"].clone();
    entry["recovery"]["snonce"] = proof["snonce"].clone();
    entry["recovery"]["t"] = proof["t"].clone();
    entry["recovery"]["epk"] = proof["epk"].clone();
    let shared = party(0x33);
    let binding = crate::crypto::ratchet_recovery::lane_binding(&conversation, &sender.public, &owner.public, "");
    let dh = ecdh_p256(&shared.secret.to_bytes(), &point(&owner.secret)).unwrap();
    let key = crate::crypto::ratchet_recovery::lane_key(&[dh.as_slice()], &binding).unwrap();
    entry["recovery"]["ciphertext"] = json!(STANDARD.encode(seal(
        key.as_slice(),
        &[7u8; 12],
        STANDARD.encode([5u8; 32]).as_bytes(),
        &binding,
    )));
    entry["recovery"]["nonce"] = json!(STANDARD.encode([7u8; 12]));
    let (item, inbound) = message(&sender, entry);
    let (client, _) = server(&owner, Vec::new(), &item, 0).await;
    let (_dir, db) = temp_db();
    let (recovery, inbound_keys) = (material(&owner), [inbound_candidate(&inbound)]);

    assert!(try_decrypt_internal_mail(&item, &context(&client, &db, &recovery, &inbound_keys)).await.is_none());
}

const ESCROW_KEY: [u8; 32] = [12u8; 32];

#[derive(Clone, Copy, Debug, PartialEq)]
enum Stored {
    Confirmed,
    OtherText,
    Unconfirmed,
    Unbound,
    IdentityKeyed,
    IdentityKeyedBesideBound,
    Absent,
    Down,
}

fn escrow_entry(row_key: &str, aad_prefix: &[u8], dedupe_key: &str, payload: &str) -> (String, Value) {
    let nonce = [4u8; 12];
    let mut aad = aad_prefix.to_vec();
    aad.extend_from_slice(dedupe_key.as_bytes());
    let sealed = seal(&ESCROW_KEY, &nonce, payload.as_bytes(), &aad);
    let entry = json!({
        "message_id": row_key,
        "encrypted_plaintext": STANDARD.encode(sealed),
        "plaintext_nonce": STANDARD.encode(nonce),
    });
    (row_key.to_string(), entry)
}

fn identity_entry(owner: &Party, dedupe_key: &str, payload: &str) -> (String, Value) {
    let nonce = [6u8; 12];
    let key = hkdf_sha256(&owner.secret.to_bytes(), b"aster.escrow.identity.v1", b"plaintext_escrow_key", 32).unwrap();
    let mut aad = b"aster.escrow.v4\0".to_vec();
    aad.extend_from_slice(dedupe_key.as_bytes());
    let row_key = format!("v4:{dedupe_key}");
    let entry = json!({
        "message_id": row_key,
        "encrypted_plaintext": STANDARD.encode(seal(&key, &nonce, payload.as_bytes(), &aad)),
        "plaintext_nonce": STANDARD.encode(nonce),
    });
    (row_key, entry)
}

fn escrow_entries(state: Stored, item_id: &str, entry: &Value, text: &str) -> std::collections::HashMap<String, Value> {
    let dedupe_key = crate::crypto::ratchet_recovery::escrow_dedupe_key(item_id, entry).unwrap();
    let mut header = json!({
        "s": SENDER,
        "c": crate::crypto::ratchet_recovery::conversation_id(OWNER, SENDER),
    });
    if state == Stored::Unconfirmed {
        header["u"] = json!(1);
    }
    let stored = if state == Stored::OtherText { "another body" } else { text };
    let bound = escrow_entry(
        &format!("v3:{dedupe_key}"),
        b"aster.escrow.v3\0",
        &dedupe_key,
        &format!("{header}\n{stored}"),
    );
    let identity = identity_entry(&party(0x12), &dedupe_key, &format!("{header}\n{stored}"));
    match state {
        Stored::IdentityKeyed => [identity].into(),
        Stored::IdentityKeyedBesideBound => [bound, identity].into(),
        Stored::Confirmed | Stored::OtherText | Stored::Unconfirmed | Stored::Down => [bound].into(),
        Stored::Unbound => [escrow_entry(&dedupe_key, b"aster.escrow.v2\0", &dedupe_key, text)].into(),
        Stored::Absent => Default::default(),
    }
}

async fn open_beside_escrow(keyed: bool, state: Stored, claimed_elsewhere: bool) -> Option<(String, bool)> {
    let (sender, owner) = (party(0x11), party(0x12));
    let (entry, rows) = if keyed {
        let (entry, row) = keyed_copy(&sender, &owner, "lane body");
        (entry, vec![row])
    } else {
        let message_key = [5u8; 32];
        let mut entry = recipient_entry(&message_key, "lane body");
        entry["recovery"] = proof_lane(&sender, &owner, &entry, &message_key, true);
        (entry, Vec::new())
    };
    let (item, inbound) = message(&sender, entry.clone());
    let escrow = escrow_entries(state, &item.id, &entry, "lane body");
    let shelf = Arc::new(std::sync::Mutex::new((escrow, state == Stored::Down)));
    let (client, _) = escrow_server(&owner, rows, &item, 0, shelf).await;
    let (_dir, db) = temp_db();
    if claimed_elsewhere {
        let key = recovery_copy_key(&entry).unwrap();
        assert!(db.claim_recovery_copy("account-1", &key, "first-item").unwrap());
    }
    let (recovery, inbound_keys) = (material(&owner), [inbound_candidate(&inbound)]);
    let escrow_keys = [Zeroizing::new(ESCROW_KEY)];
    let ctx = InternalDecryptContext {
        escrow_keys: &escrow_keys,
        ..context(&client, &db, &recovery, &inbound_keys)
    };
    try_decrypt_internal_mail(&item, &ctx)
        .await
        .map(|bundle| (bundle.body, bundle.sender_unverified))
}

#[tokio::test]
async fn a_confirmed_copy_with_the_same_text_keeps_no_notice() {
    for keyed in [true, false] {
        let opened = open_beside_escrow(keyed, Stored::Confirmed, false).await;
        assert_eq!(opened, Some(("lane body".to_string(), false)), "keyed {keyed}");
    }
}

#[tokio::test]
async fn other_escrow_states_leave_the_opened_text_flagged() {
    for keyed in [true, false] {
        for state in [Stored::OtherText, Stored::Unconfirmed, Stored::Unbound, Stored::Absent, Stored::Down] {
            let opened = open_beside_escrow(keyed, state, false).await;
            assert_eq!(opened, Some(("lane body".to_string(), true)), "keyed {keyed} {state:?}");
        }
    }
}

#[tokio::test]
async fn a_copy_already_read_under_another_message_stays_sealed() {
    for keyed in [true, false] {
        assert_eq!(open_beside_escrow(keyed, Stored::Confirmed, true).await, None, "keyed {keyed}");
    }
}

#[tokio::test]
async fn an_identity_keyed_copy_confirms_the_opened_text() {
    for state in [Stored::IdentityKeyed, Stored::IdentityKeyedBesideBound] {
        let opened = open_beside_escrow(true, state, false).await;
        assert_eq!(opened, Some(("lane body".to_string(), false)), "{state:?}");
    }
}

#[tokio::test]
async fn an_identity_keyed_copy_opens_a_message_without_a_lane() {
    let (sender, owner) = (party(0x11), party(0x12));
    let (entry, _) = keyed_copy(&sender, &owner, "lane body");
    let (item, inbound) = message(&sender, entry.clone());
    let escrow = escrow_entries(Stored::IdentityKeyed, &item.id, &entry, "lane body");
    let shelf = Arc::new(std::sync::Mutex::new((escrow, false)));
    let (client, _) = escrow_server(&owner, Vec::new(), &item, 0, shelf).await;
    for escrow_keys in [vec![Zeroizing::new(ESCROW_KEY)], Vec::new()] {
        let (_dir, db) = temp_db();
        let (recovery, inbound_keys) = (material(&owner), [inbound_candidate(&inbound)]);
        let ctx = InternalDecryptContext {
            escrow_keys: &escrow_keys,
            ..context(&client, &db, &recovery, &inbound_keys)
        };

        let bundle = try_decrypt_internal_mail(&item, &ctx).await.expect("identity keyed copy opens");

        assert_eq!(bundle.body, "lane body");
        assert!(!bundle.sender_unverified);
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Change {
    Nothing,
    EmptyStartKey,
    StartKey,
    NoPin,
    PinForAnotherKey,
    FlaggedPin,
    UnpublishedSender,
    NoCommitment,
    SeenElsewhere,
    UnreadableHistory,
}

async fn open_with_pinned_sender(change: Change, stored: Stored) -> (bool, bool) {
    let owner = party(0x12);
    let sender = party(if change == Change::UnpublishedSender { 0x13 } else { 0x11 });
    let (mut entry, row) = keyed_copy(&sender, &owner, "lane body");
    match change {
        Change::EmptyStartKey => entry["ephemeral_key"] = json!(""),
        Change::StartKey => entry["ephemeral_key"] = json!(party(0x34).public),
        Change::NoCommitment => {
            entry.as_object_mut().unwrap().remove("kc");
        }
        _ => {}
    }
    let (item, inbound) = message(&sender, entry.clone());
    let escrow = escrow_entries(stored, &item.id, &entry, "lane body");
    let shelf = Arc::new(std::sync::Mutex::new((escrow, stored == Stored::Down)));
    let (client, _) = escrow_server(&owner, vec![row], &item, 0, shelf).await;
    let (_dir, db) = temp_db();
    if change != Change::NoPin {
        let pinned = if change == Change::PinForAnotherKey { party(0x14).public } else { sender.public.clone() };
        let mut pin = confirmed_pin(&pinned);
        pin.flagged = change == Change::FlaggedPin;
        db.recipient_pin_put(&crate::crypto::recipient_trust::pin_id("account-1", SENDER), &pin).unwrap();
    }
    let mut recovery = material(&owner);
    let conversation = crate::crypto::ratchet_recovery::conversation_id(OWNER, SENDER);
    let snonce = entry["recovery"]["snonce"].as_str().unwrap().to_string();
    let history = match change {
        Change::SeenElsewhere => Some(json!({ SENDER: { "f": 0, "e": [{
            "k": crate::crypto::lane_replay::replay_key(&conversation, &snonce).unwrap(),
            "m": "another message",
            "t": 1,
        }] } })),
        Change::UnreadableHistory => Some(json!("unreadable")),
        _ => None,
    };
    recovery.lane_replay = crate::crypto::lane_replay::VaultReplay::from_value(history.as_ref());
    let inbound_keys = [inbound_candidate(&inbound)];
    let escrow_keys = [Zeroizing::new(ESCROW_KEY)];
    let ctx = InternalDecryptContext {
        escrow_keys: &escrow_keys,
        ..context(&client, &db, &recovery, &inbound_keys)
    };
    let first = try_decrypt_internal_mail(&item, &ctx).await.expect("copy opens");
    let again = try_decrypt_internal_mail(&item, &ctx).await.expect("copy opens again");
    assert_eq!(first.body, "lane body");
    (first.sender_unverified, again.sender_unverified)
}

#[tokio::test]
async fn a_pinned_and_published_sender_in_session_keeps_no_notice() {
    for change in [Change::Nothing, Change::EmptyStartKey] {
        assert_eq!(open_with_pinned_sender(change, Stored::Absent).await, (false, false), "{change:?}");
    }
}

#[tokio::test]
async fn any_missing_condition_keeps_the_notice() {
    for change in [
        Change::StartKey,
        Change::NoPin,
        Change::PinForAnotherKey,
        Change::FlaggedPin,
        Change::UnpublishedSender,
        Change::NoCommitment,
        Change::SeenElsewhere,
        Change::UnreadableHistory,
    ] {
        assert_eq!(open_with_pinned_sender(change, Stored::Absent).await, (true, true), "{change:?}");
    }
}

#[tokio::test]
async fn a_saved_copy_that_does_not_confirm_outweighs_the_pin() {
    for stored in [Stored::Unconfirmed, Stored::OtherText, Stored::Down] {
        assert_eq!(open_with_pinned_sender(Change::Nothing, stored).await, (true, true), "{stored:?}");
    }
}

#[test]
fn an_own_identity_key_is_recognized() {
    let (owner, other) = (party(0x12), party(0x11));
    let (_dir, db) = temp_db();
    let client = ApiClient::new_with_base_url("http://127.0.0.1:1");
    let recovery = material(&owner);
    let ctx = context(&client, &db, &recovery, &[]);

    assert!(is_own_identity(&ctx, OWNER, &owner.public));
    assert!(!is_own_identity(&ctx, OWNER, &other.public));
}

struct Flagged {
    dir: tempfile::TempDir,
    db: Database,
    client: ApiClient,
    shelf: Shelf,
    entry: Value,
    item: MailItem,
    recovery: RecoveryMaterial,
    inbound_keys: [crate::crypto::inbound::InboundKeyCandidate; 1],
    escrow_keys: [Zeroizing<[u8; 32]>; 1],
}

impl Flagged {
    async fn opened_while(down: bool, stored: Stored) -> Self {
        let (sender, owner) = (party(0x11), party(0x12));
        let (entry, row) = keyed_copy(&sender, &owner, "lane body");
        let (item, inbound) = message(&sender, entry.clone());
        let escrow = escrow_entries(stored, &item.id, &entry, "lane body");
        let shelf = Arc::new(std::sync::Mutex::new((escrow, down)));
        let (client, _) = escrow_server(&owner, vec![row], &item, 0, shelf.clone()).await;
        let (dir, db) = temp_db();
        let inbound_keys = [inbound_candidate(&inbound)];
        assert!(cache_mail_item(&db, "inbox", &item, b"pass", IK, &[], &inbound_keys).was_new);
        let flagged = Flagged {
            dir,
            db,
            client,
            shelf,
            entry,
            recovery: material(&owner),
            inbound_keys,
            escrow_keys: [Zeroizing::new(ESCROW_KEY)],
            item,
        };
        assert_eq!(retry_sealed_messages(&flagged.db, &flagged.context()).await, vec![flagged.item.id.clone()]);
        flagged
    }

    fn context(&self) -> InternalDecryptContext<'_> {
        InternalDecryptContext {
            escrow_keys: &self.escrow_keys,
            ..context(&self.client, &self.db, &self.recovery, &self.inbound_keys)
        }
    }

    fn publish(&self, stored: Stored) {
        let entries = escrow_entries(stored, &self.item.id, &self.entry, "lane body");
        *self.shelf.lock().unwrap() = (entries, false);
    }

    async fn recheck(&self) -> Vec<String> {
        sender_recheck_state().lock().unwrap().remove(&self.item.id);
        recheck_flagged_senders(&self.db, &self.context()).await
    }

    fn meta(&self) -> Value {
        cached_meta(&self.db, &self.item.id)
    }

    fn unverified(&self) -> bool {
        crate::message_render::sender_unverified(&self.meta())
    }

    fn pending(&self) -> bool {
        self.meta().get(SENDER_RECHECK_META_KEY).is_some()
    }
}

#[tokio::test]
async fn a_copy_stored_later_clears_the_notice_after_a_restart() {
    for down in [false, true] {
        let mut flagged = Flagged::opened_while(down, Stored::Absent).await;
        assert!(flagged.unverified() && flagged.pending(), "down {down}");
        let before = flagged.db.get_cached_message(&flagged.item.id).unwrap().unwrap();
        flagged.publish(Stored::Confirmed);
        flagged.db = Database::open_with_key(flagged.dir.path(), &[7u8; 32]).unwrap();

        assert_eq!(flagged.recheck().await, vec![flagged.item.id.clone()], "down {down}");

        let after = flagged.db.get_cached_message(&flagged.item.id).unwrap().unwrap();
        assert!(!flagged.unverified() && !flagged.pending(), "down {down}");
        assert_eq!((after.body_text, after.folder, after.flags), (before.body_text, before.folder, before.flags));
        assert!(after.imap_uid > before.imap_uid);
    }
}

#[tokio::test]
async fn a_later_copy_that_does_not_confirm_keeps_the_notice_and_ends_the_recheck() {
    for stored in [Stored::Unconfirmed, Stored::OtherText] {
        let flagged = Flagged::opened_while(false, Stored::Absent).await;
        flagged.publish(stored);

        assert!(flagged.recheck().await.is_empty(), "{stored:?}");

        assert!(flagged.unverified() && !flagged.pending(), "{stored:?}");
        assert_eq!(flagged.db.get_cached_message(&flagged.item.id).unwrap().unwrap().body_text.as_deref(), Some("lane body"));
    }
}

#[tokio::test]
async fn no_recheck_is_recorded_for_a_copy_that_cannot_confirm() {
    for stored in [Stored::Unconfirmed, Stored::OtherText] {
        let flagged = Flagged::opened_while(false, stored).await;

        assert!(flagged.unverified() && !flagged.pending(), "{stored:?}");
    }
}

#[tokio::test]
async fn a_held_sender_stays_flagged() {
    let flagged = Flagged::opened_while(false, Stored::Absent).await;
    let mut meta = flagged.meta().as_object().unwrap().clone();
    crate::db::hold_sender_meta(&mut meta);
    flagged.db.update_opened_body(&flagged.item.id, "lane body", &Value::Object(meta).to_string()).unwrap();
    flagged.publish(Stored::Confirmed);

    assert!(flagged.recheck().await.is_empty());

    assert!(flagged.unverified() && !flagged.pending());
}

#[tokio::test]
async fn a_recheck_stops_after_the_age_limit() {
    let flagged = Flagged::opened_while(false, Stored::Absent).await;
    let mut meta = flagged.meta();
    meta[SENDER_RECHECK_META_KEY] = json!(0);
    flagged.db.update_opened_body(&flagged.item.id, "lane body", &meta.to_string()).unwrap();
    flagged.publish(Stored::Confirmed);

    assert!(flagged.recheck().await.is_empty());

    assert!(flagged.unverified() && !flagged.pending());
}

#[tokio::test]
async fn a_deleted_message_is_not_restored() {
    let flagged = Flagged::opened_while(false, Stored::Absent).await;
    flagged.publish(Stored::Confirmed);
    flagged.db.delete_message_by_aster_id(&flagged.item.id).unwrap();

    assert!(flagged.recheck().await.is_empty());

    assert!(flagged.db.get_cached_message(&flagged.item.id).unwrap().is_none());
}

#[tokio::test]
async fn a_refetched_envelope_from_another_sender_keeps_the_notice() {
    for shown in ["contact@astermail.org", "bob@astermail.org, contact@astermail.org", ""] {
        let flagged = Flagged::opened_while(false, Stored::Absent).await;
        let served = if shown.is_empty() { "not an address" } else { shown };
        flagged.db.update_cached_addressing(&flagged.item.id, Some(served), None, "2026-12-29T10:00:00Z").unwrap();
        flagged.publish(Stored::Confirmed);

        assert!(flagged.recheck().await.is_empty(), "{served}");

        assert!(flagged.unverified() && !flagged.pending(), "{served}");
        let cached = flagged.db.get_cached_message(&flagged.item.id).unwrap().unwrap();
        assert_eq!(cached.sender.as_deref(), Some(served));
    }
}

#[tokio::test]
async fn a_reply_without_a_local_session_opens_and_still_opens_after_a_restart() {
    let (sender, owner) = (party(0x11), party(0x12));
    let (entry, row) = keyed_copy(&sender, &owner, "keyed body");
    assert!(entry.get("ephemeral_key").is_none());
    let (item, inbound) = message(&sender, entry);
    let (client, _) = server(&owner, vec![row], &item, 0).await;
    let (dir, db) = temp_db();
    let inbound_keys = [inbound_candidate(&inbound)];
    assert!(cache_mail_item(&db, "inbox", &item, b"pass", IK, &[], &inbound_keys).was_new);
    let recovery = material(&owner);
    clear_sealed_retry(&item.id);

    let opened = retry_sealed_messages(&db, &context(&client, &db, &recovery, &inbound_keys)).await;

    assert_eq!(opened, vec![item.id.clone()]);
    drop(db);
    let db = Database::open_with_key(dir.path(), &[7u8; 32]).unwrap();
    let body = db.get_cached_message(&item.id).unwrap().unwrap().body_text;
    assert_eq!(body.as_deref(), Some("keyed body"));
    let recovery = material(&owner);
    let again = try_decrypt_internal_mail(&item, &context(&client, &db, &recovery, &inbound_keys)).await;
    assert_eq!(again.map(|bundle| bundle.body).as_deref(), Some("keyed body"));
}

#[tokio::test]
async fn a_sealed_message_behind_two_thousand_others_still_opens() {
    let (sender, owner) = (party(0x11), party(0x12));
    let (entry, row) = keyed_copy(&sender, &owner, "keyed body");
    let (item, inbound) = message(&sender, entry);
    let (client, _) = server(&owner, vec![row], &item, 0).await;
    let (_dir, db) = temp_db();
    let (recovery, inbound_keys) = (material(&owner), [inbound_candidate(&inbound)]);
    assert!(cache_mail_item(&db, "inbox", &item, b"pass", IK, &[], &inbound_keys).was_new);
    let others = 2001;
    for index in 0..others {
        let mut other = item.clone();
        other.id = format!("sealed-filler-{index}");
        assert!(cache_mail_item(&db, "inbox", &other, b"pass", IK, &[], &inbound_keys).was_new);
    }
    let ctx = context(&client, &db, &recovery, &inbound_keys);

    let mut opened = Vec::new();
    for _ in 0..=(others + 1) / SEALED_RETRY_BATCH {
        opened.extend(retry_sealed_messages(&db, &ctx).await);
    }

    assert_eq!(opened, vec![item.id.clone()]);
}

#[tokio::test]
async fn a_message_sealed_by_an_earlier_build_opens() {
    let (sender, owner) = (party(0x11), party(0x12));
    let (entry, row) = keyed_copy(&sender, &owner, "keyed body");
    let (item, inbound) = message(&sender, entry);
    let (client, _) = server(&owner, vec![row], &item, 0).await;
    let (_dir, db) = temp_db();
    let (recovery, inbound_keys) = (material(&owner), [inbound_candidate(&inbound)]);
    assert!(cache_mail_item(&db, "inbox", &item, b"pass", IK, &[], &inbound_keys).was_new);
    let meta = cached_meta(&db, &item.id).to_string();
    db.update_opened_body(&item.id, EARLIER_RATCHET_PLACEHOLDER, &meta).unwrap();
    clear_sealed_retry(&item.id);

    let opened = retry_sealed_messages(&db, &context(&client, &db, &recovery, &inbound_keys)).await;

    assert_eq!(opened, vec![item.id.clone()]);
    let body = db.get_cached_message(&item.id).unwrap().unwrap().body_text;
    assert_eq!(body.as_deref(), Some("keyed body"));
}
