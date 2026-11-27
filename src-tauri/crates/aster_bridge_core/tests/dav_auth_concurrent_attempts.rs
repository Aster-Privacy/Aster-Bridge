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
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use aster_bridge_core::auth::app_passwords::{AppPasswords, HashGate};
use aster_bridge_core::auth::session::Session;
use aster_bridge_core::crypto::ratchet_recovery::RecoveryMaterial;
use aster_bridge_core::jmap::auth::{AuthedAccount, JmapAuth};
use axum::extract::{ConnectInfo, FromRequestParts};
use axum::http::{header, StatusCode};
use base64::Engine;
use tokio::sync::RwLock;
use zeroize::Zeroizing;

const PEER_FAIL_LIMIT: usize = 10;
const EMAIL: &str = "tester@aster.test";

fn test_session() -> Session {
    Session {
        data_kek: None,
        user_id: uuid::Uuid::new_v4(),
        username: "tester".to_string(),
        email: EMAIL.to_string(),
        access_token: Zeroizing::new("stub".to_string()),
        refresh_token: None,
        vault_passphrase: Vec::new(),
        identity_key: None,
        ratchet_identity_public: None,
        ratchet_keys: Vec::new(),
        inbound_keys: Vec::new(),
        send_identities: Vec::new(),
        default_sender_id: None,
        account_keys: Vec::new(),
        previous_keys: Default::default(),
        ratchet_recovery: RecoveryMaterial {
            storage_keys: Vec::new(),
            lane_candidates: Vec::new(),
            address_keys: Default::default(),
            prekey_seal: Default::default(),
        },
        external_pgp_key: None,
    }
}

fn auth_state(gate: Option<Arc<HashGate>>) -> (tempfile::TempDir, Arc<JmapAuth>) {
    let dir = tempfile::tempdir().unwrap();
    let db = Arc::new(aster_bridge_core::db::Database::open_with_key(dir.path(), &[7u8; 32]).unwrap());
    let passwords = Arc::new(match gate {
        Some(gate) => AppPasswords::with_gate(db, gate),
        None => AppPasswords::new(db),
    });
    passwords.store("calendar", "wxyz-good-pass-word").unwrap();
    let auth = Arc::new(JmapAuth {
        passwords,
        session: Arc::new(RwLock::new(test_session())),
    });
    (dir, auth)
}

async fn sign_in(auth: Arc<JmapAuth>, peer: String, pass: String) -> StatusCode {
    let raw = base64::engine::general_purpose::STANDARD.encode(format!("{EMAIL}:{pass}").as_bytes());
    let request = axum::http::Request::builder()
        .header(header::AUTHORIZATION, format!("Basic {raw}"))
        .body(())
        .unwrap();
    let (mut parts, _) = request.into_parts();
    let addr: SocketAddr = peer.parse().unwrap();
    parts.extensions.insert(ConnectInfo(addr));
    match AuthedAccount::from_request_parts(&mut parts, &auth).await {
        Ok(_) => StatusCode::OK,
        Err(response) => response.status(),
    }
}

async fn burst(auth: &Arc<JmapAuth>, ip: &str, count: u16) -> Vec<StatusCode> {
    let mut tasks = Vec::new();
    for n in 0..count {
        tasks.push(tokio::spawn(sign_in(
            auth.clone(),
            format!("{ip}:{}", 40000 + n),
            format!("wxyz-guess-{n:04}"),
        )));
    }
    let mut statuses = Vec::new();
    for task in tasks {
        statuses.push(task.await.unwrap());
    }
    statuses
}

fn checked(statuses: &[StatusCode]) -> usize {
    statuses.iter().filter(|s| **s == StatusCode::UNAUTHORIZED).count()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_guesses_from_one_lan_peer_stay_within_the_peer_limit() {
    let (_dir, auth) = auth_state(Some(Arc::new(HashGate::new(2, Duration::from_secs(600)))));
    let ip = "192.168.201.7";
    let statuses = burst(&auth, ip, 40).await;
    let after = sign_in(auth.clone(), format!("{ip}:41000"), "wxyz-guess-last".to_string()).await;
    assert_eq!(after, StatusCode::TOO_MANY_REQUESTS, "the peer limit is active once the burst is over");
    assert!(
        checked(&statuses) <= PEER_FAIL_LIMIT,
        "one LAN peer had {} wrong passwords checked in one window (limit {}); statuses {:?}",
        checked(&statuses),
        PEER_FAIL_LIMIT,
        statuses
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_guesses_with_the_shipped_gate_stay_within_the_peer_limit() {
    let (_dir, auth) = auth_state(None);
    let ip = "192.168.201.8";
    let statuses = burst(&auth, ip, 60).await;
    assert!(
        checked(&statuses) <= PEER_FAIL_LIMIT,
        "one LAN peer had {} wrong passwords checked in one window with the shipped gate (limit {}); statuses {:?}",
        checked(&statuses),
        PEER_FAIL_LIMIT,
        statuses
    );
}
