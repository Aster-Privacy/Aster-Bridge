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

use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use serde_json::{json, Value};
use tokio::sync::RwLock;
use uuid::Uuid;

use crate::api_client::ApiClient;
use crate::auth::session::Session;
use crate::error::{
    BridgeError, Result, ENCRYPTION_REQUIRED_TEXT, ENCRYPTION_SETTING_UNKNOWN_TEXT,
};

const OFF_IS_CURRENT_FOR: Duration = Duration::from_secs(60);
const ARMOR_BEGIN: &str = "-----BEGIN PGP MESSAGE-----";
const ARMOR_END: &str = "-----END PGP MESSAGE-----";
const ARMOR_HEADERS: [&str; 5] = ["Version", "Comment", "MessageID", "Hash", "Charset"];
const PLAIN_TEXT_OPEN: &str = "<div style=\"white-space: pre-wrap\">";
const PLAIN_TEXT_CLOSE: &str = "</div>";

fn read_as_off() -> &'static Mutex<HashMap<Uuid, Instant>> {
    static READ_AS_OFF: OnceLock<Mutex<HashMap<Uuid, Instant>>> = OnceLock::new();
    READ_AS_OFF.get_or_init(|| Mutex::new(HashMap::new()))
}

fn remember_reading(user_id: Uuid, requires_encryption: bool, now: Instant) {
    if let Ok(mut readings) = read_as_off().lock() {
        if requires_encryption {
            readings.remove(&user_id);
        } else {
            readings.insert(user_id, now);
        }
    }
}

fn recently_off(user_id: Uuid, now: Instant) -> bool {
    read_as_off()
        .lock()
        .ok()
        .and_then(|readings| readings.get(&user_id).copied())
        .is_some_and(|read_at| now.saturating_duration_since(read_at) < OFF_IS_CURRENT_FOR)
}

async fn requires_encryption(user_id: Uuid, client: &ApiClient, access_token: &str) -> Result<bool> {
    if recently_off(user_id, Instant::now()) {
        return Ok(false);
    }
    match client.get_require_encryption(access_token).await {
        Ok(required) => {
            remember_reading(user_id, required, Instant::now());
            Ok(required)
        }
        Err(
            error @ (BridgeError::PlanUpgradeRequired(_)
            | BridgeError::ClientUpgradeRequired(_)
            | BridgeError::GuardRequired(_)
            | BridgeError::GuardPending { .. }),
        ) => Err(error),
        Err(error) => {
            tracing::warn!("could not read the Require encryption setting: {}", error);
            Err(BridgeError::EncryptionSettingUnknown(
                ENCRYPTION_SETTING_UNKNOWN_TEXT.to_string(),
            ))
        }
    }
}

pub(crate) async fn apply_encryption_setting(
    payload: &mut Value,
    copy_recipients: &[String],
    session: &Arc<RwLock<Session>>,
    client: &ApiClient,
    access_token: &str,
) -> Result<()> {
    let user_id = session.read().await.user_id;
    let setting = requires_encryption(user_id, client, access_token).await;
    if matches!(setting, Ok(false)) {
        return Ok(());
    }
    if matches!(setting, Ok(true) | Err(BridgeError::EncryptionSettingUnknown(_))) {
        if let Some(armor) = encrypted_message(payload) {
            let copies: serde_json::Map<String, Value> = copy_recipients
                .iter()
                .map(|address| (address.to_lowercase(), json!(armor)))
                .collect();
            payload["external_pgp_bodies"] = Value::Object(copies);
            payload["obscure_subject"] = json!(false);
            return Ok(());
        }
    }
    setting?;
    Err(BridgeError::EncryptionRequired(
        ENCRYPTION_REQUIRED_TEXT.to_string(),
    ))
}

fn encrypted_message(payload: &Value) -> Option<String> {
    let has_attachments = match payload.get("attachments") {
        None | Some(Value::Null) => false,
        Some(Value::Array(list)) => !list.is_empty(),
        Some(_) => true,
    };
    if has_attachments {
        return None;
    }
    let body = payload.get("body")?.as_str()?;
    let text = if payload.get("is_html").and_then(Value::as_bool).unwrap_or(false) {
        text_of_plain_fragment(body)?
    } else {
        body.replace("\r\n", "\n")
    };
    let armor = text.trim();
    is_encrypted_armor(armor).then(|| armor.to_string())
}

fn text_of_plain_fragment(html: &str) -> Option<String> {
    let inner = html
        .trim()
        .strip_prefix(PLAIN_TEXT_OPEN)?
        .strip_suffix(PLAIN_TEXT_CLOSE)?
        .replace("<br>", "\n");
    if inner.contains('<') {
        return None;
    }
    Some(
        inner
            .replace("&lt;", "<")
            .replace("&gt;", ">")
            .replace("&quot;", "\"")
            .replace("&#39;", "'")
            .replace("&amp;", "&"),
    )
}

fn is_encrypted_armor(armor: &str) -> bool {
    if !armor.is_ascii() {
        return false;
    }
    let mut lines = armor.lines().map(str::trim_end);
    if lines.next() != Some(ARMOR_BEGIN) || lines.next_back() != Some(ARMOR_END) {
        return false;
    }
    loop {
        match lines.next() {
            Some("") => break,
            Some(line) if is_armor_header(line) => {}
            _ => return false,
        }
    }
    let mut encoded = String::new();
    let mut has_checksum = false;
    for line in lines {
        if line.is_empty() {
            continue;
        }
        if has_checksum {
            return false;
        }
        if line.len() == 5 && line.starts_with('=') {
            has_checksum = true;
            continue;
        }
        encoded.push_str(line);
    }
    STANDARD
        .decode(encoded)
        .is_ok_and(|bytes| starts_with_session_key(&bytes))
}

fn is_armor_header(line: &str) -> bool {
    line.split_once(':')
        .is_some_and(|(name, _)| ARMOR_HEADERS.contains(&name))
}

fn starts_with_session_key(bytes: &[u8]) -> bool {
    let Some(first) = bytes.first().copied().filter(|first| first & 0x80 != 0) else {
        return false;
    };
    let tag = if first & 0x40 != 0 {
        first & 0x3f
    } else {
        (first >> 2) & 0x0f
    };
    matches!(tag, 1 | 3)
}

#[cfg(test)]
pub(crate) mod test_support {
    use super::*;
    use axum::http::StatusCode;
    use axum::response::IntoResponse;
    use axum::routing::{get, post};
    use axum::{Json, Router};
    use std::sync::atomic::{AtomicUsize, Ordering};

    pub(crate) struct SendBackend {
        pub base: String,
        pub readings: Arc<AtomicUsize>,
        pub sent: Arc<Mutex<Vec<Value>>>,
    }

    impl SendBackend {
        pub(crate) fn client(&self) -> Arc<ApiClient> {
            Arc::new(ApiClient::new_with_base_url(&self.base))
        }

        pub(crate) fn sent(&self) -> Vec<Value> {
            self.sent.lock().unwrap().clone()
        }

        pub(crate) fn readings(&self) -> usize {
            self.readings.load(Ordering::SeqCst)
        }
    }

    pub(crate) async fn send_backend(setting: Option<bool>) -> SendBackend {
        let readings = Arc::new(AtomicUsize::new(0));
        let sent: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(Vec::new()));
        let (counted, kept) = (readings.clone(), sent.clone());
        let app = Router::new()
            .route(
                "/settings/v1/encryption",
                get(move || {
                    counted.fetch_add(1, Ordering::SeqCst);
                    async move {
                        match setting {
                            Some(required) => {
                                Json(json!({"require_encryption": required})).into_response()
                            }
                            None => (
                                StatusCode::SERVICE_UNAVAILABLE,
                                Json(json!({"error": "unavailable"})),
                            )
                                .into_response(),
                        }
                    }
                }),
            )
            .route(
                "/bridge/v1/send",
                post(move |Json(body): Json<Value>| {
                    kept.lock().unwrap().push(body);
                    async { Json(json!({"success": true})) }
                }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        SendBackend { base, readings, sent }
    }

    pub(crate) fn armored(first_byte: u8) -> String {
        let mut bytes = vec![first_byte];
        bytes.extend((0u8..90).map(|n| n.wrapping_mul(37)));
        let encoded = STANDARD.encode(bytes);
        let (first, second) = encoded.split_at(64);
        format!("{ARMOR_BEGIN}\nVersion: Example 1.0\n\n{first}\n{second}\n=abcd\n{ARMOR_END}")
    }
}

#[cfg(test)]
mod tests {
    use super::test_support::{armored, send_backend};
    use super::*;

    const PUBLIC_KEY_PACKET: u8 = 0xc1;
    const PASSWORD_PACKET: u8 = 0xc3;
    const OLD_FORMAT_PUBLIC_KEY_PACKET: u8 = 0x85;
    const LITERAL_PACKET: u8 = 0xcb;

    fn plain(body: &str) -> Value {
        json!({"to": ["bob@example.com"], "subject": "hi", "body": body, "is_html": false})
    }

    fn fragment(text: &str) -> String {
        format!(
            "{PLAIN_TEXT_OPEN}{}{PLAIN_TEXT_CLOSE}",
            crate::smtp::reply_thread::plain_text_to_html(text)
        )
    }

    #[test]
    fn an_off_reading_is_reused_for_one_minute() {
        let user_id = Uuid::new_v4();
        let read_at = Instant::now();
        assert!(!recently_off(user_id, read_at));
        remember_reading(user_id, false, read_at);
        assert!(recently_off(user_id, read_at + Duration::from_secs(59)));
        assert!(!recently_off(user_id, read_at + Duration::from_secs(60)));
        assert!(!recently_off(Uuid::new_v4(), read_at));
    }

    #[test]
    fn an_on_reading_replaces_an_off_reading() {
        let user_id = Uuid::new_v4();
        let read_at = Instant::now();
        remember_reading(user_id, false, read_at);
        remember_reading(user_id, true, read_at);
        assert!(!recently_off(user_id, read_at));
    }

    #[tokio::test]
    async fn an_off_setting_is_read_once_for_several_messages() {
        let backend = send_backend(Some(false)).await;
        let client = backend.client();
        let user_id = Uuid::new_v4();
        assert!(!requires_encryption(user_id, &client, "token").await.unwrap());
        assert!(!requires_encryption(user_id, &client, "token").await.unwrap());
        assert_eq!(backend.readings(), 1);
    }

    #[tokio::test]
    async fn an_on_setting_is_read_for_each_message() {
        let backend = send_backend(Some(true)).await;
        let client = backend.client();
        let user_id = Uuid::new_v4();
        assert!(requires_encryption(user_id, &client, "token").await.unwrap());
        assert!(requires_encryption(user_id, &client, "token").await.unwrap());
        assert_eq!(backend.readings(), 2);
    }

    #[tokio::test]
    async fn a_failed_reading_is_reported_as_unknown() {
        let backend = send_backend(None).await;
        for client in [
            backend.client(),
            Arc::new(ApiClient::new_with_base_url("http://127.0.0.1:1")),
        ] {
            let error = requires_encryption(Uuid::new_v4(), &client, "token").await.unwrap_err();
            assert!(matches!(error, BridgeError::EncryptionSettingUnknown(_)), "{:?}", error);
        }
    }

    #[test]
    fn encrypted_text_is_recognized_in_plain_and_fragment_bodies() {
        for packet in [PUBLIC_KEY_PACKET, PASSWORD_PACKET, OLD_FORMAT_PUBLIC_KEY_PACKET] {
            let armor = armored(packet);
            assert_eq!(encrypted_message(&plain(&armor)), Some(armor.clone()));
            let with_line_ends = format!("{}\r\n", armor.replace('\n', "\r\n"));
            assert_eq!(encrypted_message(&plain(&with_line_ends)), Some(armor.clone()));
            let mut html = plain(&fragment(&with_line_ends));
            html["is_html"] = json!(true);
            assert_eq!(encrypted_message(&html), Some(armor));
        }
    }

    #[test]
    fn text_around_or_inside_the_encrypted_block_is_not_accepted() {
        let armor = armored(PUBLIC_KEY_PACKET);
        for body in [
            "hello".to_string(),
            String::new(),
            format!("hello\n{armor}"),
            format!("{armor}\n-- \nBob"),
            format!("{armor}\n{armor}"),
            armor.replace("Version: Example 1.0", "a readable line"),
            armor.replace("=abcd", "a readable line"),
            format!("{ARMOR_BEGIN}\n\n{ARMOR_END}"),
            ARMOR_BEGIN.to_string(),
            armored(LITERAL_PACKET),
        ] {
            assert_eq!(encrypted_message(&plain(&body)), None, "{body}");
        }
    }

    #[test]
    fn html_and_attachments_are_not_treated_as_encrypted() {
        let armor = armored(PUBLIC_KEY_PACKET);
        let mut html = plain(&format!("<p>{armor}</p>"));
        html["is_html"] = json!(true);
        assert_eq!(encrypted_message(&html), None);
        let mut with_file = plain(&armor);
        with_file["attachments"] = json!([{"name": "a.txt"}]);
        assert_eq!(encrypted_message(&with_file), None);
        with_file["attachments"] = json!([]);
        assert!(encrypted_message(&with_file).is_some());
    }
}
