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
#![cfg(feature = "test-support")]

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use aster_bridge_core::api_client::ApiClient;
use aster_bridge_core::auth::app_passwords::AppPasswords;
use aster_bridge_core::auth::session::Session;
use aster_bridge_core::crypto::ratchet_recovery::RecoveryMaterial;
use aster_bridge_core::jmap::auth::{AuthedAccount, JmapAuth};
use axum::extract::{ConnectInfo, FromRequestParts};
use axum::http::{header, StatusCode};
use base64::Engine;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::sync::{broadcast, RwLock};
use zeroize::Zeroizing;

const EMAIL: &str = "tester@aster.test";
const GOOD: &str = "wxyz-good-pass-word";
const SENDERS: usize = 1024;
const TRIALS: usize = 4;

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

async fn web_attempt(auth: Arc<JmapAuth>, port: u16, user: &str, pass: &str) -> StatusCode {
    let raw = base64::engine::general_purpose::STANDARD.encode(format!("{user}:{pass}").as_bytes());
    let request = axum::http::Request::builder()
        .header(header::AUTHORIZATION, format!("Basic {raw}"))
        .body(())
        .unwrap();
    let (mut parts, _) = request.into_parts();
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    parts.extensions.insert(ConnectInfo(addr));
    match AuthedAccount::from_request_parts(&mut parts, &auth).await {
        Ok(_) => StatusCode::OK,
        Err(response) => response.status(),
    }
}

async fn imap_login(port: u16) -> (String, Duration) {
    let stream = tokio::net::TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let (read, mut write) = stream.into_split();
    let mut reader = BufReader::new(read);
    let mut greeting = String::new();
    reader.read_line(&mut greeting).await.unwrap();
    let started = Instant::now();
    write
        .write_all(format!("a1 LOGIN {EMAIL} {GOOD}\r\n").as_bytes())
        .await
        .unwrap();
    write.flush().await.unwrap();
    let mut reply = String::new();
    loop {
        let mut line = String::new();
        let n = tokio::time::timeout(Duration::from_secs(60), reader.read_line(&mut line))
            .await
            .expect("no IMAP reply")
            .unwrap();
        reply.push_str(&line);
        if n == 0 || line.starts_with("a1 ") {
            break;
        }
    }
    let _ = write.write_all(b"a2 LOGOUT\r\n").await;
    (reply, started.elapsed())
}

struct Bridge {
    _dir: tempfile::TempDir,
    auth: Arc<JmapAuth>,
    imap_port: u16,
    imap: tokio::task::JoinHandle<aster_bridge_core::error::Result<()>>,
}

async fn bridge() -> Bridge {
    let dir = tempfile::tempdir().unwrap();
    let db = Arc::new(aster_bridge_core::db::Database::open_with_key(dir.path(), &[7u8; 32]).unwrap());
    let _ = db.seed_jmap_mailboxes();
    let passwords = Arc::new(AppPasswords::new(db.clone()));
    passwords.store("mail", GOOD).unwrap();
    passwords.store("calendar", "abcd-efgh-jkmn-pqrs").unwrap();
    passwords.store("contacts", "tuvw-xyz2-3456-789a").unwrap();
    let session = Arc::new(RwLock::new(test_session()));
    let auth = Arc::new(JmapAuth {
        passwords: passwords.clone(),
        session: session.clone(),
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let imap_port = listener.local_addr().unwrap().port();
    let client = Arc::new(ApiClient::new_with_base_url("http://127.0.0.1:1"));
    let (tx, _rx) = broadcast::channel(16);
    let imap = tokio::spawn(aster_bridge_core::imap::server::serve(
        listener, session, db, client, passwords, tx, None,
    ));
    Bridge { _dir: dir, auth, imap_port, imap }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn web_sign_in_load_leaves_mail_sign_in_working() {
    aster_bridge_core::tls::install_default_crypto_provider();
    let mut bridges = Vec::new();
    for _ in 0..TRIALS {
        bridges.push(bridge().await);
    }
    let target = bridges[0].auth.clone();
    assert_eq!(
        web_attempt(target.clone(), 30000, "nobody", "zzzz-zzzz-zzzz-zzzz").await,
        StatusCode::UNAUTHORIZED
    );

    let stop = Arc::new(AtomicBool::new(false));
    let busy = Arc::new(AtomicUsize::new(0));
    let sent = Arc::new(AtomicUsize::new(0));
    let mut tasks = Vec::new();
    for n in 0..SENDERS {
        let auth = target.clone();
        let stop = stop.clone();
        let busy = busy.clone();
        let sent = sent.clone();
        tasks.push(tokio::spawn(async move {
            let mut i = 0u32;
            while !stop.load(Ordering::SeqCst) {
                let status = web_attempt(auth.clone(), (20000 + n % 40000) as u16, "nobody", &format!("guess-{n}-{i}")).await;
                sent.fetch_add(1, Ordering::SeqCst);
                if status == StatusCode::SERVICE_UNAVAILABLE {
                    busy.fetch_add(1, Ordering::SeqCst);
                }
                i += 1;
            }
        }));
    }
    let started = Instant::now();
    while busy.load(Ordering::SeqCst) == 0 && started.elapsed() < Duration::from_secs(30) {
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let saturated = busy.load(Ordering::SeqCst) > 0;
    let mut loaded = Vec::new();
    for b in &bridges {
        loaded.push(imap_login(b.imap_port).await);
    }
    stop.store(true, Ordering::SeqCst);
    for task in tasks {
        let _ = task.await;
    }
    let mut quiet = Vec::new();
    for b in &bridges {
        quiet.push(imap_login(b.imap_port).await.0);
    }
    for b in &bridges {
        b.imap.abort();
    }

    assert!(saturated, "the web sign-in lane never filled up, so the load proved nothing");
    assert!(sent.load(Ordering::SeqCst) > SENDERS);
    for (reply, wait) in &loaded {
        assert!(reply.contains("a1 OK"), "mail sign-in under web load took {wait:?} and got {reply:?}");
        assert!(!reply.contains("AUTHENTICATIONFAILED"), "{reply:?}");
    }
    assert!(quiet.iter().all(|r| r.contains("a1 OK")), "{quiet:?}");
}
