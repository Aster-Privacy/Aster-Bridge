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
use reqwest::Client;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::{BridgeError, Result};

const USER_AGENT_OS: &str = if cfg!(target_os = "windows") {
    "Windows"
} else if cfg!(target_os = "macos") {
    "macOS"
} else if cfg!(target_os = "linux") {
    "Linux"
} else {
    std::env::consts::OS
};
const USER_AGENT: &str = concat!("AsterBridge/", env!("CARGO_PKG_VERSION"));

pub const VAULT_LEVEL_HEADER: &str = "x-aster-vault-level";
pub const VAULT_LEVEL: &str = "2";
pub const CLIENT_LEVEL_HEADER: &str = "x-aster-client-level";
pub const CLIENT_LEVEL: &str = "1";
const UPDATE_REQUIRED: &str = "Your account requires a newer version of Aster Bridge. Install the latest version, then try again.";
pub const CRYPTO_VERSION_PARAM: &str = "crypto_version";
pub const CRYPTO_VERSION: u32 = 1;

fn default_headers() -> reqwest::header::HeaderMap {
    let mut headers = reqwest::header::HeaderMap::new();
    headers.insert("x-aster-client", reqwest::header::HeaderValue::from_static("aster-bridge"));
    headers.insert(CLIENT_LEVEL_HEADER, reqwest::header::HeaderValue::from_static(CLIENT_LEVEL));
    headers.insert(VAULT_LEVEL_HEADER, reqwest::header::HeaderValue::from_static(VAULT_LEVEL));
    headers.insert(crate::guard::error::GUARD_HEADER, reqwest::header::HeaderValue::from_static("1"));
    headers
}

fn user_agent() -> String {
    format!("{} ({})", USER_AGENT, USER_AGENT_OS)
}
const API_BASE_URL: &str = "https://app.astermail.org/api";
const ERR_BODY_MAX: usize = 256;
const SEND_MAIL_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(900);
pub const ATTACHMENT_TRANSFER_TIMEOUT: std::time::Duration = SEND_MAIL_TIMEOUT;
pub const DOMAIN_CHECK_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(45);

#[allow(dead_code)]
async fn err_body(resp: reqwest::Response) -> String {
    let status = resp.status();
    let body = resp.text().await.unwrap_or_default();
    let truncated: String = body.chars().take(ERR_BODY_MAX).collect();
    format!("{}: {}", status, truncated)
}

#[derive(Debug, Deserialize)]
struct PublishedRatchetIdentity {
    kem_identity_key: String,
}

#[derive(Debug, Deserialize)]
struct PublishedRatchetIdentityHistory {
    #[serde(default)]
    entries: Vec<crate::crypto::sender_key_retirement::IdentityHistoryEntry>,
}

fn urlencoding_path(segment: &str) -> String {
    percent_encoding::utf8_percent_encode(segment, percent_encoding::NON_ALPHANUMERIC).to_string()
}

async fn map_response_error(resp: reqwest::Response) -> BridgeError {
    let status = resp.status();
    let retry_after = crate::guard::error::parse_retry_after_header(
        resp.headers()
            .get(reqwest::header::RETRY_AFTER)
            .and_then(|value| value.to_str().ok()),
    );
    let body = resp.text().await.unwrap_or_default();
    map_error_parts(status, &body, retry_after)
}

fn map_guard_signal(status: reqwest::StatusCode, signal: crate::guard::error::GuardSignal) -> BridgeError {
    use crate::guard::error::GuardSignal;
    match signal {
        GuardSignal::Required { message } => BridgeError::GuardRequired(message),
        GuardSignal::Pending { device_id, activates_at, change_id } => BridgeError::GuardPending {
            device_id,
            activates_at,
            change_id,
        },
        GuardSignal::Throttled { message, retry_after_secs } => {
            if let Some(secs) = retry_after_secs {
                crate::guard::error::note_retry_after(secs);
            }
            BridgeError::Api(format!("{}: {}", status, message))
        }
        GuardSignal::Other { message } => BridgeError::Api(format!("{}: {}", status, message)),
    }
}

fn map_error_parts(status: reqwest::StatusCode, body: &str, retry_after: Option<u64>) -> BridgeError {
    if let Some(signal) = crate::guard::error::parse_guard_signal(body, retry_after) {
        if status == reqwest::StatusCode::UNAUTHORIZED {
            crate::auth::session::request_token_refresh();
        }
        return map_guard_signal(status, signal);
    }
    legacy_error_body(status, body)
}

pub(crate) fn api_error_from_parts(
    status: reqwest::StatusCode,
    body: &str,
    retry_after: Option<u64>,
) -> BridgeError {
    map_error_parts(status, body, retry_after)
}

fn map_error_body(status: reqwest::StatusCode, body: &str) -> BridgeError {
    map_error_parts(status, body, None)
}

fn is_plan_limit_error(status: reqwest::StatusCode, body: &str) -> bool {
    status == reqwest::StatusCode::FORBIDDEN
        && serde_json::from_str::<serde_json::Value>(body)
            .ok()
            .and_then(|parsed| {
                parsed
                    .get("code")
                    .and_then(|v| v.as_str())
                    .map(|code| code == "PLAN_LIMIT_EXCEEDED")
            })
            .unwrap_or(false)
}

fn legacy_error_body(status: reqwest::StatusCode, body: &str) -> BridgeError {
    if status == reqwest::StatusCode::UNAUTHORIZED {
        crate::auth::session::request_token_refresh();
    }
    if status == reqwest::StatusCode::UPGRADE_REQUIRED || status == reqwest::StatusCode::CONFLICT {
        if let Ok(parsed) = serde_json::from_str::<serde_json::Value>(body) {
            if parsed.get("code").and_then(|v| v.as_str()) == Some("CLIENT_UPGRADE_REQUIRED") {
                return BridgeError::ClientUpgradeRequired(UPDATE_REQUIRED.to_string());
            }
        }
    }
    if status == reqwest::StatusCode::FORBIDDEN {
        if let Ok(parsed) = serde_json::from_str::<serde_json::Value>(body) {
            if parsed.get("code").and_then(|v| v.as_str()) == Some(crate::error::SENDING_DISABLED_CODE) {
                return BridgeError::SendingDisabled(crate::error::SENDING_DISABLED_TEXT.to_string());
            }
            if parsed.get("code").and_then(|v| v.as_str()) == Some(crate::error::SENDING_LIMITED_CODE) {
                let can_verify = parsed
                    .get("details")
                    .and_then(|details| details.get("can_verify_by_upgrade"))
                    .and_then(|v| v.as_bool())
                    .unwrap_or(true);
                let text = if can_verify {
                    crate::error::SENDING_LIMITED_VERIFY_TEXT
                } else {
                    crate::error::SENDING_LIMITED_TEXT
                };
                return BridgeError::SendingLimited(text.to_string());
            }
            if parsed.get("error").and_then(|v| v.as_str()) == Some("plan_upgrade_required") {
                let msg = parsed
                    .get("message")
                    .and_then(|v| v.as_str())
                    .unwrap_or("Aster Bridge requires a Star plan or higher.")
                    .to_string();
                return BridgeError::PlanUpgradeRequired(msg);
            }
        }
    }
    if status == reqwest::StatusCode::BAD_REQUEST {
        if let Ok(parsed) = serde_json::from_str::<serde_json::Value>(body) {
            if parsed.get("code").and_then(|v| v.as_str()) == Some(crate::crypto::own_address::SELF_COPY_REQUIRED_CODE) {
                let listed = parsed
                    .get("self_addresses")
                    .or_else(|| parsed.get("details").and_then(|d| d.get("self_addresses")))
                    .and_then(|v| v.as_array())
                    .map(|list| {
                        list.iter()
                            .filter_map(|v| v.as_str())
                            .take(32)
                            .collect::<Vec<_>>()
                            .join(",")
                    })
                    .unwrap_or_default();
                return BridgeError::Api(format!(
                    "{}: {} {}",
                    status,
                    crate::crypto::own_address::SELF_COPY_REQUIRED_CODE,
                    listed
                ));
            }
            if parsed
                .get("error")
                .and_then(|v| v.as_str())
                .is_some_and(|text| text.starts_with(crate::error::ENCRYPTION_REQUIRED_PREFIX))
            {
                return BridgeError::EncryptionRequired(crate::error::ENCRYPTION_REQUIRED_TEXT.to_string());
            }
            let refused = parsed.get("code").and_then(|v| v.as_str()).and_then(|code| {
                crate::error::recipient_key_error(code, parsed.get("error").and_then(|v| v.as_str()))
            });
            if let Some(refused) = refused {
                return refused;
            }
            if parsed.get("code").and_then(|v| v.as_str()) == Some("ATTACHMENTS_TOO_LARGE") {
                let msg = parsed
                    .get("error")
                    .and_then(|v| v.as_str())
                    .unwrap_or("attachments exceed the size limit for your plan")
                    .chars()
                    .take(200)
                    .collect::<String>();
                return BridgeError::MessageTooLarge(msg);
            }
        }
    }
    let truncated: String = body.chars().take(ERR_BODY_MAX).collect();
    BridgeError::Api(format!("{}: {}", status, truncated))
}

#[derive(Debug, Clone, Deserialize)]
pub struct VaultRecord {
    pub encrypted_vault: String,
    pub vault_nonce: String,
    #[serde(default)]
    pub vault_kdf_iterations: Option<u32>,
    #[serde(default)]
    pub vault_recovered_write_count: Option<i64>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct StorageKeyWrap {
    pub key_id: String,
    pub wrap: String,
    #[serde(default)]
    pub nonce: Option<String>,
}

#[derive(Debug, Deserialize)]
struct StorageKeyWrapList {
    #[serde(default)]
    wraps: Vec<StorageKeyWrap>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ContactRecord {
    pub id: String,
    pub contact_token: String,
    pub encrypted_data: String,
    pub data_nonce: String,
    #[serde(default)]
    pub integrity_hash: Option<String>,
    #[serde(default)]
    pub data_version: Option<u32>,
    #[serde(default)]
    pub revision: Option<i64>,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Deserialize)]
pub struct ContactListResponse {
    pub items: Vec<ContactRecord>,
    #[serde(default)]
    pub next_cursor: Option<String>,
    #[serde(default)]
    pub has_more: bool,
}

#[derive(Debug, Serialize)]
pub struct CreateContactRequest {
    pub contact_token: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name_search_token: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email_search_token: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub company_search_token: Option<String>,
    pub encrypted_data: String,
    pub data_nonce: String,
    pub integrity_hash: String,
    pub data_version: u32,
}

#[derive(Debug, Deserialize)]
pub struct CreateContactResponse {
    pub id: String,
}

#[derive(Debug, Serialize)]
pub struct UpdateContactRequest {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expected_revision: Option<i64>,
    pub encrypted_data: String,
    pub data_nonce: String,
    pub integrity_hash: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name_search_token: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email_search_token: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub company_search_token: Option<String>,
}

pub struct ApiClient {
    client: Client,
    base_url: String,
}

#[derive(Deserialize)]
pub struct EscrowPlaintextResponse {
    pub message_id: String,
    pub encrypted_plaintext: String,
    pub plaintext_nonce: String,
}

#[derive(Debug, Deserialize)]
pub struct PqSecretResponse {
    pub key_id: i32,
    pub encrypted_secret: String,
    pub secret_nonce: String,
}

#[derive(Debug, Deserialize)]
pub struct BundlePqPrekey {
    pub key_id: u32,
    pub public_key: String,
}

#[derive(Debug, Deserialize)]
pub struct PrekeyBundle {
    pub kem_identity_key: String,
    pub signed_prekey: String,
    #[serde(default)]
    pub signed_prekey_signature: Option<String>,
    #[serde(default)]
    pub pq_prekey: Option<BundlePqPrekey>,
    #[serde(default)]
    pub pq_kem_public_key: Option<String>,
    #[serde(default)]
    pub x3dh_max_version: Option<i16>,
    #[serde(default)]
    pub ec_one_time_prekey: Option<serde_json::Value>,
    #[serde(default)]
    pub address_scoped: Option<bool>,
}

#[derive(Debug, Deserialize)]
pub struct AddressBundleUploadResponse {
    #[serde(default)]
    pub success: bool,
    #[serde(default)]
    pub active: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AddressBundleUpload {
    Active,
    Inactive,
    Unsupported,
    Rejected,
}

#[derive(Debug, Deserialize)]
pub struct EcPrekeySecretResponse {
    pub encrypted_secret: String,
    pub secret_nonce: String,
}

#[derive(Debug, Deserialize)]
pub struct RecipientPublicKey {
    pub public_key: String,
    #[serde(default)]
    pub internal: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecipientKeyLookup {
    pub public_key: Option<String>,
    pub internal: bool,
}

#[derive(Debug, Serialize)]
pub struct ReportEnvelopeCapability<'a> {
    pub client_id: &'a str,
    pub max_envelope_marker: i16,
    pub platform: &'a str,
    pub identity_fingerprint: Option<&'a str>,
    pub x3dh_max_version: i16,
    pub pgp_external_version: i16,
    pub bound_envelope_version: i16,
    pub address_identity_version: i16,
    pub stored_field_version: i16,
    pub recovery_lane_version: i16,
}

#[derive(Debug, Deserialize)]
pub struct EnvelopeCapabilityResponse {
    pub success: bool,
    #[serde(default)]
    pub min_supported_marker: Option<i16>,
    #[serde(default)]
    pub pq_hybrid_enabled: bool,
    #[serde(default)]
    pub identity_verified: bool,
}

#[derive(Debug, Serialize)]
pub struct CreateMailItem<'a> {
    pub item_type: &'a str,
    pub encrypted_envelope: &'a str,
    pub envelope_nonce: &'a str,
    pub folder_token: &'a str,
    pub content_hash: &'a str,
}

#[derive(Debug, Serialize)]
pub struct CreateImportJobBody<'a> {
    pub source: &'a str,
    pub total_emails: i32,
}

#[derive(Debug, Deserialize)]
pub struct CreateImportJobResponse {
    pub id: String,
}

#[derive(Debug, Deserialize)]
pub struct BulkMetadataResponse {
    #[serde(default)]
    pub updated_count: i64,
}

#[derive(Debug, Deserialize)]
pub struct ImportJobSummary {
    pub id: String,
    #[serde(default)]
    pub source: String,
    #[serde(default)]
    pub status: String,
}

#[derive(Debug, Deserialize)]
pub struct ImportJobListResponse {
    #[serde(default)]
    pub jobs: Vec<ImportJobSummary>,
}

#[derive(Debug, Serialize)]
pub struct UpdateImportJobBody<'a> {
    pub status: &'a str,
}

#[derive(Debug, Serialize)]
pub struct ImportedEmail<'a> {
    pub message_id_hash: &'a str,
    pub encrypted_envelope: &'a str,
    pub envelope_nonce: &'a str,
    pub content_hash: &'a str,
    pub item_type: &'a str,
    pub received_at: &'a str,
    pub has_attachments: bool,
    pub attachment_count: i16,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub thread_token: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub folder_token: Option<&'a str>,
    pub is_read: bool,
    pub is_starred: bool,
    pub is_archived: bool,
    pub is_spam: bool,
    pub is_trashed: bool,
}

#[derive(Debug, Serialize)]
pub struct StoreImportedEmailsBody<'a> {
    pub emails: Vec<ImportedEmail<'a>>,
    pub hash_scheme: i32,
}

#[derive(Debug, Deserialize)]
#[allow(dead_code)]
pub struct StoreImportedEmailsResponse {
    #[serde(default)]
    pub stored_count: i32,
    #[serde(default)]
    pub duplicate_count: i32,
    #[serde(default)]
    pub skipped_quota_count: i32,
    #[serde(default)]
    pub quota_exceeded: bool,
}

#[derive(Debug, Deserialize)]
#[allow(dead_code)]
pub struct SyncResponse {
    pub items: Vec<MailItem>,
}

#[derive(Debug, Serialize)]
pub struct CreateAttachmentBody<'a> {
    pub encrypted_data: &'a str,
    pub data_nonce: &'a str,
    pub encrypted_meta: &'a str,
    pub meta_nonce: &'a str,
    pub seq_num: i16,
}

#[derive(Debug, Serialize)]
pub struct CreateDraftBody<'a> {
    pub draft_type: &'a str,
    pub encrypted_content: &'a str,
    pub content_nonce: &'a str,
    pub content_hash: &'a str,
    pub size_bytes: i64,
    pub has_attachments: bool,
    pub attachment_count: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reply_to_id: Option<&'a str>,
}

#[derive(Debug, Deserialize)]
#[allow(dead_code)]
pub struct DraftListItem {
    pub id: String,
    pub draft_type: String,
    #[serde(default)]
    pub reply_to_id: Option<String>,
    pub encrypted_content: String,
    pub content_nonce: String,
    pub version: i64,
    #[serde(default)]
    pub has_attachments: bool,
    #[serde(default)]
    pub attachment_count: i64,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Deserialize)]
pub struct DraftListResponse {
    pub items: Vec<DraftListItem>,
    #[serde(default)]
    pub next_cursor: Option<String>,
    #[serde(default)]
    pub has_more: bool,
}

#[derive(Debug, Deserialize)]
pub struct CreateDraftResponse {
    pub id: String,
    #[serde(default)]
    pub version: i64,
}

#[derive(Debug, Serialize)]
pub struct DeviceCodeRequest {
    pub ed25519_pk: String,
    pub mlkem_pk: String,
    pub x25519_pk: String,
    pub machine_name: String,
    pub device_type: String,
    pub envelope_versions: Vec<u8>,
}

#[derive(Debug, Deserialize)]
pub struct DeviceCodeResponse {
    pub code: String,
    pub expires_in: u64,
}

#[derive(Debug, Serialize)]
pub struct DeviceChallengeRequest {
    pub device_id: Uuid,
}

#[derive(Debug, Deserialize)]
#[allow(dead_code)]
pub struct DeviceChallengeResponse {
    pub challenge_id: Uuid,
    pub nonce: String,
    pub expires_in: u64,
}

#[derive(Debug, Serialize)]
pub struct DeviceLoginRequest {
    pub challenge_id: Uuid,
    pub signature: String,
}

#[derive(Debug, Deserialize)]
#[allow(dead_code)]
pub struct DeviceLoginResponse {
    pub user_id: Uuid,
    pub username: String,
    pub email: String,
    pub access_token: Option<String>,
    pub refresh_token: Option<String>,
    pub encrypted_vault: String,
    pub vault_nonce: String,
    #[serde(default)]
    pub vault_kdf_iterations: Option<u32>,
    #[serde(default)]
    pub vault_recovered_write_count: Option<i64>,
}

#[derive(Debug, Serialize)]
pub struct RefreshSessionRequest {
    pub refresh_token: String,
    pub expected_user_id: String,
}

#[derive(Debug, Deserialize)]
pub struct RefreshSessionResponse {
    pub access_token: Option<String>,
    pub refresh_token: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct DeviceCodeStatusResponse {
    pub status: String,
    pub device_id: Option<Uuid>,
    pub sealed_envelope: Option<String>,
    #[serde(default)]
    pub activates_at: Option<chrono::DateTime<chrono::Utc>>,
}

#[derive(Debug, Deserialize)]
#[allow(dead_code)]
pub struct UserProfileResponse {
    pub user_id: uuid::Uuid,
    pub username: String,
    pub email: String,
    pub display_name: Option<String>,
    pub profile_color: Option<String>,
    pub profile_picture: Option<String>,
}

#[derive(Debug, Deserialize)]
#[allow(dead_code)]
pub struct PlanInfoResponse {
    pub plan_code: String,
    pub has_bridge_access: bool,
}

#[derive(Deserialize)]
pub struct AccountKeyTokenResponse {
    pub token: String,
}

#[derive(Deserialize)]
pub struct ExternalPgpKeyRecord {
    pub fingerprint: String,
    #[serde(default)]
    pub wrapped_private_key: Option<String>,
}

#[derive(Deserialize)]
pub struct ExternalPgpKeyResponse {
    #[serde(default)]
    pub key: Option<ExternalPgpKeyRecord>,
}

#[derive(Deserialize)]
pub struct AccountKeyTokenHistoryEntry {
    pub token: String,
}

#[derive(Deserialize)]
pub struct AccountKeyTokenHistoryResponse {
    #[serde(default)]
    pub entries: Vec<AccountKeyTokenHistoryEntry>,
}

#[derive(Debug, Deserialize)]
pub struct PreferencesResponse {
    #[serde(default)]
    pub preferences_version: Option<u64>,
    pub encrypted_preferences: Option<String>,
    pub preferences_nonce: Option<String>,
}

#[derive(Debug, Deserialize)]
#[allow(dead_code)]
pub struct MailListResponse {
    pub items: Vec<MailItem>,
    pub total: i64,
    pub has_more: bool,
    pub next_cursor: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct OwnLaneKey {
    pub record: String,
    pub sealed_private: String,
}

#[derive(Debug, Deserialize)]
struct OwnLaneKeysResponse {
    keys: Vec<OwnLaneKey>,
}

#[derive(Debug, Deserialize, Clone)]
#[allow(dead_code)]
pub struct MailItem {
    pub id: String,
    pub item_type: String,
    pub encrypted_envelope: String,
    pub envelope_nonce: String,
    pub ephemeral_key: Option<String>,
    pub ephemeral_pq_key: Option<String>,
    pub sender_sealed: Option<String>,
    pub folder_token: String,
    pub is_external: bool,
    #[serde(default)]
    pub system_origin: bool,
    pub thread_token: Option<String>,
    pub thread_message_count: Option<i16>,
    pub created_at: String,
    pub encrypted_metadata: Option<String>,
    pub metadata_nonce: Option<String>,
    pub metadata_version: Option<i16>,
    pub scheduled_at: Option<String>,
    pub send_status: Option<String>,
    pub message_ts: Option<String>,
    pub snoozed_until: Option<String>,
    pub expires_at: Option<String>,
    pub expiry_type: Option<String>,
    pub is_spam: Option<bool>,
    pub is_read: Option<bool>,
    pub is_starred: Option<bool>,
    #[serde(default)]
    pub has_attachments: Option<bool>,
    #[serde(default)]
    pub attachment_count: Option<i16>,
    #[serde(default)]
    pub labels: Option<Vec<MailItemLabel>>,
    #[serde(default)]
    pub tag_tokens: Option<Vec<String>>,
}

impl MailItem {
    pub fn is_system_message(&self) -> bool {
        self.system_origin && !self.is_external
    }
}

#[derive(Debug, Deserialize, Clone, Default)]
pub struct MailItemLabel {
    pub token: String,
}

#[derive(Debug, Deserialize, Clone)]
pub struct FolderDefinition {
    pub id: String,
    pub label_token: String,
    pub encrypted_name: String,
    pub name_nonce: String,
    #[serde(default)]
    pub is_system: bool,
    #[serde(default)]
    pub is_password_protected: bool,
    #[serde(default)]
    pub sort_order: i16,
    #[serde(default)]
    pub parent_token: Option<String>,
    #[serde(default)]
    pub folder_type: Option<String>,
    #[serde(default)]
    pub created_at: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct FolderListResponse {
    pub labels: Vec<FolderDefinition>,
    #[serde(default)]
    pub has_more: bool,
}

#[derive(Debug, Deserialize, Clone)]
pub struct TagDefinition {
    pub id: String,
    pub tag_token: String,
    pub encrypted_name: String,
    pub name_nonce: String,
    #[serde(default)]
    pub parent_token: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct TagListResponse {
    pub tags: Vec<TagDefinition>,
    #[serde(default)]
    pub has_more: bool,
}

#[derive(Debug, Deserialize)]
pub struct CreateTagResponse {
    pub id: String,
}

#[derive(Debug, Serialize)]
pub struct CreateTagBody<'a> {
    pub tag_token: &'a str,
    pub encrypted_name: &'a str,
    pub name_nonce: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub encrypted_color: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub color_nonce: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parent_token: Option<&'a str>,
}

#[derive(Debug, Serialize, Default)]
pub struct UpdateTagBody<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub encrypted_name: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name_nonce: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub encrypted_color: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub color_nonce: Option<&'a str>,
}

#[derive(Debug, Deserialize)]
pub struct CreateFolderResponse {
    pub id: String,
}

#[derive(Debug, Serialize)]
pub struct CreateFolderBody<'a> {
    pub label_token: &'a str,
    pub encrypted_name: &'a str,
    pub name_nonce: &'a str,
    pub folder_type: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub encrypted_color: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub color_nonce: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parent_token: Option<&'a str>,
}

#[derive(Debug, Serialize, Default)]
pub struct UpdateFolderBody<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub encrypted_name: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name_nonce: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub encrypted_color: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub color_nonce: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parent_token: Option<&'a str>,
}

#[derive(Debug, Deserialize, Clone)]
#[allow(dead_code)]
pub struct AttachmentResponse {
    pub id: String,
    pub mail_item_id: String,
    pub encrypted_data: String,
    pub data_nonce: String,
    pub encrypted_meta: String,
    #[serde(default)]
    pub meta_nonce: String,
    #[serde(default)]
    pub size_bytes: i64,
    pub seq_num: i16,
    #[serde(default)]
    pub created_at: Option<String>,
}

#[derive(Debug, Deserialize, Clone)]
pub struct AttachmentListResponse {
    pub attachments: Vec<AttachmentResponse>,
    #[serde(default)]
    pub total: i64,
}

#[derive(Debug, Deserialize, Clone)]
#[allow(dead_code)]
pub struct AliasResponse {
    pub id: String,
    pub encrypted_local_part: String,
    pub local_part_nonce: String,
    #[serde(default)]
    pub encrypted_display_name: Option<String>,
    #[serde(default)]
    pub display_name_nonce: Option<String>,
    pub alias_address_hash: String,
    pub domain: String,
    pub is_enabled: bool,
    pub is_random: bool,
    #[serde(default)]
    pub encrypted_note: Option<String>,
    #[serde(default)]
    pub note_nonce: Option<String>,
}

#[derive(Debug, Deserialize)]
#[allow(dead_code)]
pub struct AliasListResponse {
    pub aliases: Vec<AliasResponse>,
    #[serde(default)]
    pub total: i64,
    #[serde(default)]
    pub has_more: bool,
    #[serde(default)]
    pub max_aliases: i64,
}

#[derive(Debug, Deserialize, Clone)]
#[allow(dead_code)]
pub struct CustomDomainResponse {
    pub id: String,
    pub domain_name: String,
    pub status: String,
    #[serde(default)]
    pub catch_all_enabled: Option<bool>,
    #[serde(default)]
    pub txt_verified: Option<bool>,
    #[serde(default)]
    pub mx_verified: Option<bool>,
    #[serde(default)]
    pub spf_verified: Option<bool>,
    #[serde(default)]
    pub dkim_verified: Option<bool>,
    #[serde(default)]
    pub dmarc_configured: Option<bool>,
    #[serde(default)]
    pub is_shared: Option<bool>,
    #[serde(default)]
    pub is_purchased: Option<bool>,
}

impl CustomDomainResponse {
    pub fn is_named(&self, name: &str) -> bool {
        let ascii = |domain: &str| idna::domain_to_ascii(domain).unwrap_or_else(|_| domain.to_lowercase());
        ascii(&self.domain_name) == ascii(name)
    }
}

#[derive(Debug, Deserialize, Clone)]
pub struct DomainDnsRecord {
    pub record_type: String,
    pub host: String,
    #[serde(default)]
    pub zone: Option<String>,
    #[serde(default)]
    pub zone_host: Option<String>,
    #[serde(default)]
    pub fqdn: Option<String>,
    pub value: String,
    #[serde(default)]
    pub purpose: Option<String>,
    #[serde(default)]
    pub is_verified: Option<bool>,
    #[serde(default)]
    pub priority: Option<i64>,
    #[serde(default)]
    pub required: Option<bool>,
    #[serde(default)]
    pub caveat_key: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct DomainDnsRecordsResponse {
    pub records: Vec<DomainDnsRecord>,
}

#[derive(Debug, Deserialize)]
pub struct DomainCheckResponse {
    pub status: String,
    #[serde(default)]
    pub message: Option<String>,
}

#[derive(Debug, Deserialize)]
#[allow(dead_code)]
pub struct DomainListResponse {
    pub domains: Vec<CustomDomainResponse>,
    #[serde(default)]
    pub total: i64,
    #[serde(default)]
    pub max_domains: i64,
}

#[derive(Debug, Deserialize, Clone)]
#[allow(dead_code)]
pub struct DomainAddressResponse {
    pub id: String,
    pub domain_id: String,
    pub encrypted_local_part: String,
    pub local_part_nonce: String,
    pub local_part_hash: String,
    #[serde(default)]
    pub encrypted_display_name: Option<String>,
    #[serde(default)]
    pub display_name_nonce: Option<String>,
    pub is_enabled: bool,
    #[serde(default)]
    pub is_primary: bool,
}

#[derive(Debug, Deserialize)]
#[allow(dead_code)]
pub struct DomainAddressListResponse {
    pub addresses: Vec<DomainAddressResponse>,
    #[serde(default)]
    pub total: i64,
}

const STEP_UP_REQUIRED_CODE: &str = "STEP_UP_REQUIRED";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrekeyRemoval {
    Removed,
    ProofRequired,
}

#[derive(Debug, Deserialize)]
pub struct EncryptionSaltResponse {
    pub salt: String,
    #[serde(default)]
    pub totp_required: bool,
    #[serde(default)]
    pub kdf_version: u8,
}

#[derive(Debug, Deserialize)]
pub struct LoginSaltsResponse {
    #[serde(default)]
    pub login_salt: Option<String>,
    #[serde(default)]
    pub retired_salts: Vec<String>,
}

#[derive(Debug, Clone, Default, Deserialize, PartialEq, Eq)]
pub struct SendingBlocks {
    #[serde(default)]
    pub primary: bool,
    #[serde(default)]
    pub alias_ids: Vec<String>,
    #[serde(default)]
    pub domain_address_ids: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[allow(dead_code)]
pub struct DefaultSenderResponse {
    #[serde(default)]
    pub sender_id: Option<String>,
}

#[derive(Debug, Default, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub struct DisplayAddressPreference {
    #[serde(default)]
    pub display_sender_id: Option<String>,
    #[serde(default)]
    pub entitled: bool,
}

fn saves_sent_copies_by_default() -> bool {
    true
}

#[derive(Debug, Deserialize)]
pub struct SentCopiesResponse {
    #[serde(default = "saves_sent_copies_by_default")]
    pub save_sent_copies: bool,
}

#[derive(Debug, Deserialize)]
pub struct EncryptionSettingResponse {
    pub require_encryption: bool,
}

#[derive(Debug, Clone)]
pub struct MailListQuery {
    pub item_type: Option<String>,
    pub is_trashed: Option<bool>,
    pub is_archived: Option<bool>,
    pub is_spam: Option<bool>,
    pub limit: Option<i64>,
    pub cursor: Option<String>,
}

#[allow(dead_code)]
impl Default for ApiClient {
    fn default() -> Self {
        Self::new()
    }
}

impl ApiClient {
    pub fn new() -> Self {
        let default_headers = default_headers();
        let client = crate::tls_pinning::pinned_client_builder(
            default_headers,
            &user_agent(),
            std::time::Duration::from_secs(30),
        )
        .expect("failed to build pinned HTTP client");

        Self {
            client,
            base_url: API_BASE_URL.to_string(),
        }
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn new_with_base_url(base_url: &str) -> Self {
        let default_headers = default_headers();
        let client = Client::builder()
            .default_headers(default_headers)
            .user_agent(user_agent())
            .timeout(std::time::Duration::from_secs(30))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .expect("failed to build HTTP client");
        Self {
            client,
            base_url: base_url.to_string(),
        }
    }

    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    pub(crate) fn http(&self) -> &Client {
        &self.client
    }

    pub async fn generate_device_code(&self, req: &DeviceCodeRequest) -> Result<DeviceCodeResponse> {
        let resp = self.client
            .post(format!("{}/core/v1/auth/device/code", self.base_url))
            .json(req)
            .send()
            .await?;

        if !resp.status().is_success() {
            return Err(map_response_error(resp).await);
        }

        resp.json().await.map_err(BridgeError::from)
    }

    pub async fn poll_device_code_status(&self, code: &str) -> Result<DeviceCodeStatusResponse> {
        let resp = self.client
            .get(format!("{}/core/v1/auth/device/code/status", self.base_url))
            .query(&[("code", code)])
            .send()
            .await?;

        if !resp.status().is_success() {
            return Err(map_response_error(resp).await);
        }

        resp.json().await.map_err(BridgeError::from)
    }

    pub async fn device_challenge(&self, device_id: Uuid) -> Result<DeviceChallengeResponse> {
        let resp = self.client
            .post(format!("{}/core/v1/auth/device/challenge", self.base_url))
            .json(&DeviceChallengeRequest { device_id })
            .send()
            .await?;

        if !resp.status().is_success() {
            return Err(map_response_error(resp).await);
        }

        resp.json().await.map_err(BridgeError::from)
    }

    pub async fn device_login(&self, req: &DeviceLoginRequest) -> Result<DeviceLoginResponse> {
        let resp = self.client
            .post(format!("{}/core/v1/auth/device/login", self.base_url))
            .json(req)
            .send()
            .await?;

        if !resp.status().is_success() {
            return Err(map_response_error(resp).await);
        }

        resp.json().await.map_err(BridgeError::from)
    }

    pub async fn refresh_session(&self, req: &RefreshSessionRequest) -> Result<RefreshSessionResponse> {
        let resp = self.client
            .post(format!("{}/core/v1/auth/refresh", self.base_url))
            .json(req)
            .send()
            .await?;

        if !resp.status().is_success() {
            return Err(map_response_error(resp).await);
        }

        resp.json().await.map_err(BridgeError::from)
    }

    pub async fn get_user_profile(&self, access_token: &str) -> Result<UserProfileResponse> {
        let resp = self.client
            .get(format!("{}/core/v1/auth/me", self.base_url))
            .bearer_auth(access_token)
            .send()
            .await?;

        if !resp.status().is_success() {
            return Err(map_response_error(resp).await);
        }

        resp.json().await.map_err(BridgeError::from)
    }

    pub async fn get_plan_info(&self, access_token: &str) -> Result<PlanInfoResponse> {
        let resp = self.client
            .get(format!("{}/core/v1/billing/plan", self.base_url))
            .bearer_auth(access_token)
            .send()
            .await?;

        if !resp.status().is_success() {
            return Err(map_response_error(resp).await);
        }

        resp.json().await.map_err(BridgeError::from)
    }

    pub async fn get_preferences(&self, access_token: &str) -> Result<PreferencesResponse> {
        let resp = self.client
            .get(format!("{}/settings/v1/preferences", self.base_url))
            .bearer_auth(access_token)
            .send()
            .await?;

        if !resp.status().is_success() {
            return Err(map_response_error(resp).await);
        }

        resp.json().await.map_err(BridgeError::from)
    }

    pub async fn get_account_key_token(
        &self,
        access_token: &str,
    ) -> Result<Option<AccountKeyTokenResponse>> {
        let resp = self
            .client
            .get(format!("{}/crypto/v1/keys/account-key", self.base_url))
            .bearer_auth(access_token)
            .send()
            .await?;

        if resp.status() == reqwest::StatusCode::NOT_FOUND {
            return Ok(None);
        }
        if !resp.status().is_success() {
            return Err(map_response_error(resp).await);
        }

        resp.json().await.map(Some).map_err(BridgeError::from)
    }

    pub async fn get_external_pgp_key(
        &self,
        access_token: &str,
    ) -> Result<Option<ExternalPgpKeyRecord>> {
        let resp = self
            .client
            .get(format!("{}/crypto/v1/keys/pgp/external", self.base_url))
            .bearer_auth(access_token)
            .send()
            .await?;

        if resp.status() == reqwest::StatusCode::NOT_FOUND {
            return Ok(None);
        }
        if !resp.status().is_success() {
            return Err(map_response_error(resp).await);
        }

        let body: ExternalPgpKeyResponse = resp.json().await.map_err(BridgeError::from)?;
        Ok(body.key)
    }

    pub async fn get_account_key_token_history(
        &self,
        access_token: &str,
    ) -> Result<Vec<AccountKeyTokenHistoryEntry>> {
        let resp = self
            .client
            .get(format!(
                "{}/crypto/v1/keys/account-key/history",
                self.base_url
            ))
            .bearer_auth(access_token)
            .send()
            .await?;

        if resp.status() == reqwest::StatusCode::NOT_FOUND {
            return Ok(Vec::new());
        }
        if !resp.status().is_success() {
            return Err(map_response_error(resp).await);
        }

        let body: AccountKeyTokenHistoryResponse = resp.json().await.map_err(BridgeError::from)?;
        Ok(body.entries)
    }

    pub async fn get_account_key_format_writes(&self, access_token: &str) -> bool {
        let resp = match self
            .client
            .get(format!(
                "{}/crypto/v1/keys/account-key/capabilities",
                self.base_url
            ))
            .bearer_auth(access_token)
            .send()
            .await
        {
            Ok(resp) if resp.status().is_success() => resp,
            _ => return false,
        };

        match resp.bytes().await {
            Ok(body) => crate::crypto::sent_copy::parse_format_writes(&body),
            Err(_) => false,
        }
    }

    pub async fn request_envelope_v2_admission(
        &self,
        access_token: &str,
    ) -> crate::crypto::envelope_v2::Level2Admission {
        use crate::crypto::envelope_v2::Level2Admission;
        let resp = match self
            .client
            .post(format!(
                "{}/core/v1/auth/me/storage-rekey/envelope-v2",
                self.base_url
            ))
            .bearer_auth(access_token)
            .send()
            .await
        {
            Ok(resp) => resp,
            Err(_) => return Level2Admission::Unknown,
        };
        let status = resp.status();
        let body = resp.bytes().await.unwrap_or_default();
        let parsed = serde_json::from_slice::<serde_json::Value>(&body).ok();
        if status.is_success() {
            let admitted = parsed
                .as_ref()
                .and_then(|v| v.get("level2_admitted"))
                .and_then(|v| v.as_bool())
                == Some(true);
            return if admitted {
                Level2Admission::Admitted
            } else {
                Level2Admission::Unknown
            };
        }
        if status == reqwest::StatusCode::UNAUTHORIZED {
            crate::auth::session::request_token_refresh();
        }
        let refused = status == reqwest::StatusCode::CONFLICT
            && parsed
                .as_ref()
                .and_then(|v| v.get("code"))
                .and_then(|v| v.as_str())
                == Some("VAULT_LEVEL2_NOT_ADMITTED");
        if refused {
            Level2Admission::Refused
        } else {
            Level2Admission::Unknown
        }
    }

    pub async fn get_login_salts(&self, access_token: &str) -> Result<Vec<String>> {
        let resp = self.client
            .get(format!("{}/core/v1/auth/me/login-salt", self.base_url))
            .bearer_auth(access_token)
            .send()
            .await?;

        if !resp.status().is_success() {
            return Err(map_response_error(resp).await);
        }

        let body: LoginSaltsResponse = resp.json().await.map_err(BridgeError::from)?;
        Ok(body.login_salt.into_iter().chain(body.retired_salts).collect())
    }

    pub async fn get_default_sender(&self, access_token: &str) -> Result<Option<String>> {
        let resp = self.client
            .get(format!("{}/settings/v1/preferences/default-sender", self.base_url))
            .bearer_auth(access_token)
            .send()
            .await?;

        if !resp.status().is_success() {
            return Err(map_response_error(resp).await);
        }

        let body: DefaultSenderResponse = resp.json().await.map_err(BridgeError::from)?;
        Ok(body.sender_id)
    }

    pub async fn get_display_address(&self, access_token: &str) -> Result<DisplayAddressPreference> {
        let resp = self.client
            .get(format!("{}/settings/v1/preferences/display-address", self.base_url))
            .bearer_auth(access_token)
            .send()
            .await?;

        if resp.status() == reqwest::StatusCode::NOT_FOUND {
            return Ok(DisplayAddressPreference::default());
        }

        if !resp.status().is_success() {
            return Err(map_response_error(resp).await);
        }

        resp.json().await.map_err(BridgeError::from)
    }

    pub async fn get_sent_copies(&self, access_token: &str) -> Result<bool> {
        let resp = self.client
            .get(format!("{}/settings/v1/preferences/sent-copies", self.base_url))
            .bearer_auth(access_token)
            .send()
            .await?;

        if resp.status() == reqwest::StatusCode::NOT_FOUND {
            return Ok(true);
        }

        if !resp.status().is_success() {
            return Err(map_response_error(resp).await);
        }

        let body: SentCopiesResponse = resp.json().await.map_err(BridgeError::from)?;
        Ok(body.save_sent_copies)
    }

    pub async fn get_require_encryption(&self, access_token: &str) -> Result<bool> {
        let resp = self.client
            .get(format!("{}/settings/v1/encryption", self.base_url))
            .bearer_auth(access_token)
            .send()
            .await?;

        if !resp.status().is_success() {
            return Err(map_response_error(resp).await);
        }

        let body: EncryptionSettingResponse = resp.json().await.map_err(BridgeError::from)?;
        Ok(body.require_encryption)
    }

    pub async fn get_sending_blocks(&self, access_token: &str) -> Result<SendingBlocks> {
        let resp = self.client
            .get(format!("{}/addresses/v1/aliases/sending-blocks", self.base_url))
            .bearer_auth(access_token)
            .send()
            .await?;

        if !resp.status().is_success() {
            return Err(map_response_error(resp).await);
        }

        resp.json().await.map_err(BridgeError::from)
    }

    pub async fn set_default_sender(&self, access_token: &str, sender_id: Option<&str>) -> Result<()> {
        let resp = self.client
            .put(format!("{}/settings/v1/preferences/default-sender", self.base_url))
            .bearer_auth(access_token)
            .json(&serde_json::json!({ "sender_id": sender_id }))
            .send()
            .await?;

        if !resp.status().is_success() {
            return Err(map_response_error(resp).await);
        }

        Ok(())
    }

    pub async fn get_prekey_bundle(
        &self,
        access_token: &str,
        username: &str,
        email: &str,
    ) -> Result<PrekeyBundle> {
        let resp = self.client
            .get(format!(
                "{}/crypto/v1/ratchet/prekey-bundle/{}",
                self.base_url,
                urlencoding_path(username)
            ))
            .query(&[("email", email)])
            .query(&[(CRYPTO_VERSION_PARAM, CRYPTO_VERSION)])
            .bearer_auth(access_token)
            .send()
            .await?;

        if !resp.status().is_success() {
            return Err(map_response_error(resp).await);
        }

        resp.json().await.map_err(BridgeError::from)
    }

    pub async fn find_prekey_bundle(
        &self,
        access_token: &str,
        username: &str,
        email: &str,
    ) -> Result<Option<PrekeyBundle>> {
        self.find_prekey_bundle_in_scope(access_token, username, email, false).await
    }

    pub async fn find_prekey_bundle_in_scope(
        &self,
        access_token: &str,
        username: &str,
        email: &str,
        address_scope: bool,
    ) -> Result<Option<PrekeyBundle>> {
        let mut query = vec![("email", email)];
        if address_scope && !email.trim().is_empty() {
            query.push(("scope", "address"));
        }
        let resp = self.client
            .get(format!(
                "{}/crypto/v1/ratchet/prekey-bundle/{}",
                self.base_url,
                urlencoding_path(username)
            ))
            .query(&query)
            .query(&[(CRYPTO_VERSION_PARAM, CRYPTO_VERSION)])
            .bearer_auth(access_token)
            .send()
            .await?;

        if resp.status() == reqwest::StatusCode::NOT_FOUND {
            return Ok(None);
        }
        if !resp.status().is_success() {
            return Err(map_response_error(resp).await);
        }

        resp.json().await.map(Some).map_err(BridgeError::from)
    }

    pub async fn lookup_ratchet_identity_key(
        &self,
        access_token: &str,
        username: &str,
        email: &str,
    ) -> std::result::Result<Option<String>, crate::crypto::sender_key_directory::LookupFailure> {
        let current: Option<PublishedRatchetIdentity> = self
            .lookup_directory_json(
                access_token,
                format!("{}/crypto/v1/ratchet/identity/{}", self.base_url, urlencoding_path(username)),
                email,
            )
            .await?;
        Ok(current.map(|entry| entry.kem_identity_key).filter(|key| !key.is_empty()))
    }

    pub async fn lookup_ratchet_identity_history(
        &self,
        access_token: &str,
        username: &str,
        email: &str,
    ) -> std::result::Result<
        Vec<crate::crypto::sender_key_retirement::IdentityHistoryEntry>,
        crate::crypto::sender_key_directory::LookupFailure,
    > {
        let history: Option<PublishedRatchetIdentityHistory> = self
            .lookup_directory_json(
                access_token,
                format!(
                    "{}/crypto/v1/ratchet/prekey-bundle/{}/history",
                    self.base_url,
                    urlencoding_path(username)
                ),
                email,
            )
            .await?;
        Ok(history
            .map(|history| history.entries)
            .unwrap_or_default()
            .into_iter()
            .filter(|entry| !entry.kem_identity_key.is_empty())
            .collect())
    }

    async fn lookup_directory_json<T: serde::de::DeserializeOwned>(
        &self,
        access_token: &str,
        url: String,
        email: &str,
    ) -> std::result::Result<Option<T>, crate::crypto::sender_key_directory::LookupFailure> {
        use crate::crypto::sender_key_directory::LookupFailure;
        let resp = self
            .client
            .get(url)
            .query(&[("email", email)])
            .bearer_auth(access_token)
            .send()
            .await
            .map_err(|_| LookupFailure::Failed)?;
        let status = resp.status();
        if status == reqwest::StatusCode::NOT_FOUND {
            return Ok(None);
        }
        if status == reqwest::StatusCode::TOO_MANY_REQUESTS {
            let header = crate::guard::error::parse_retry_after_header(
                resp.headers()
                    .get(reqwest::header::RETRY_AFTER)
                    .and_then(|value| value.to_str().ok()),
            );
            let body = resp.text().await.unwrap_or_default();
            let hinted = match crate::guard::error::parse_guard_signal(&body, header) {
                Some(crate::guard::error::GuardSignal::Throttled { retry_after_secs, .. }) => retry_after_secs,
                _ => header,
            };
            return Err(LookupFailure::Throttled(hinted));
        }
        if !status.is_success() {
            tracing::debug!("directory lookup failed: {}", map_response_error(resp).await);
            return Err(LookupFailure::Failed);
        }
        resp.json().await.map(Some).map_err(|_| LookupFailure::Failed)
    }

    pub async fn get_recipient_public_key(
        &self,
        access_token: &str,
        username: &str,
        email: &str,
    ) -> Result<Option<String>> {
        Ok(self
            .lookup_recipient_key(access_token, username, email)
            .await?
            .and_then(|lookup| lookup.public_key))
    }

    pub async fn lookup_recipient_key(
        &self,
        access_token: &str,
        username: &str,
        email: &str,
    ) -> Result<Option<RecipientKeyLookup>> {
        let resp = self.client
            .get(format!(
                "{}/crypto/v1/keys/public/{}",
                self.base_url,
                urlencoding_path(username)
            ))
            .query(&[("email", email)])
            .bearer_auth(access_token)
            .send()
            .await?;

        if resp.status() == reqwest::StatusCode::NOT_FOUND {
            return Ok(None);
        }
        if !resp.status().is_success() {
            return Err(map_response_error(resp).await);
        }

        let body: RecipientPublicKey = resp.json().await.map_err(BridgeError::from)?;
        let key = body.public_key.trim().to_string();
        Ok(Some(RecipientKeyLookup {
            public_key: if key.is_empty() { None } else { Some(key) },
            internal: body.internal,
        }))
    }

    pub async fn put_address_bundle<T: Serialize + ?Sized>(
        &self,
        access_token: &str,
        entry: &T,
    ) -> Result<AddressBundleUpload> {
        let resp = self.client
            .put(format!("{}/crypto/v1/ratchet/address-bundle", self.base_url))
            .bearer_auth(access_token)
            .json(entry)
            .send()
            .await?;

        let status = resp.status();
        if status == reqwest::StatusCode::NOT_FOUND || status == reqwest::StatusCode::METHOD_NOT_ALLOWED {
            return Ok(AddressBundleUpload::Unsupported);
        }
        let transient = matches!(
            status,
            reqwest::StatusCode::UNAUTHORIZED
                | reqwest::StatusCode::REQUEST_TIMEOUT
                | reqwest::StatusCode::TOO_MANY_REQUESTS
        );
        if status.is_client_error() && !transient {
            return Ok(AddressBundleUpload::Rejected);
        }
        if !status.is_success() {
            return Err(map_response_error(resp).await);
        }

        let body: AddressBundleUploadResponse = resp.json().await.map_err(BridgeError::from)?;
        crate::crypto::sender_key_directory::invalidate_all();
        Ok(if body.active {
            AddressBundleUpload::Active
        } else {
            AddressBundleUpload::Inactive
        })
    }

    pub async fn report_envelope_capability(
        &self,
        access_token: &str,
        body: &ReportEnvelopeCapability<'_>,
    ) -> Result<EnvelopeCapabilityResponse> {
        let resp = self.client
            .post(format!("{}/crypto/v1/ratchet/envelope-capability", self.base_url))
            .bearer_auth(access_token)
            .json(body)
            .send()
            .await?;

        if !resp.status().is_success() {
            return Err(map_response_error(resp).await);
        }

        resp.json().await.map_err(BridgeError::from)
    }

    pub async fn delete_mail_item_permanent(&self, access_token: &str, item_id: &str) -> Result<()> {
        let resp = self.client
            .delete(format!("{}/mail/v1/messages/{}", self.base_url, item_id))
            .bearer_auth(access_token)
            .send()
            .await?;
        if !resp.status().is_success() {
            return Err(map_response_error(resp).await);
        }
        Ok(())
    }

    pub async fn create_mail_item(
        &self,
        access_token: &str,
        req: &CreateMailItem<'_>,
    ) -> Result<serde_json::Value> {
        let resp = self.client
            .post(format!("{}/mail/v1/messages", self.base_url))
            .bearer_auth(access_token)
            .json(req)
            .send()
            .await?;

        if !resp.status().is_success() {
            return Err(map_response_error(resp).await);
        }

        resp.json().await.map_err(BridgeError::from)
    }

    pub async fn create_import_job(
        &self,
        access_token: &str,
        body: &CreateImportJobBody<'_>,
    ) -> Result<CreateImportJobResponse> {
        let resp = self
            .client
            .post(format!("{}/mail/v1/email_import/jobs", self.base_url))
            .bearer_auth(access_token)
            .json(body)
            .send()
            .await?;

        if !resp.status().is_success() {
            return Err(map_response_error(resp).await);
        }

        resp.json().await.map_err(BridgeError::from)
    }

    pub async fn list_import_jobs(&self, access_token: &str) -> Result<ImportJobListResponse> {
        let resp = self
            .client
            .get(format!("{}/mail/v1/email_import/jobs", self.base_url))
            .bearer_auth(access_token)
            .send()
            .await?;

        if !resp.status().is_success() {
            return Err(map_response_error(resp).await);
        }

        resp.json().await.map_err(BridgeError::from)
    }

    pub async fn update_import_job(
        &self,
        access_token: &str,
        job_id: &str,
        body: &UpdateImportJobBody<'_>,
    ) -> Result<()> {
        let resp = self
            .client
            .put(format!(
                "{}/mail/v1/email_import/jobs/{}",
                self.base_url, job_id
            ))
            .bearer_auth(access_token)
            .json(body)
            .send()
            .await?;

        if !resp.status().is_success() {
            return Err(map_response_error(resp).await);
        }

        Ok(())
    }

    pub async fn store_imported_emails(
        &self,
        access_token: &str,
        job_id: &str,
        body: &StoreImportedEmailsBody<'_>,
    ) -> Result<StoreImportedEmailsResponse> {
        let resp = self
            .client
            .post(format!(
                "{}/mail/v1/email_import/jobs/{}/emails",
                self.base_url, job_id
            ))
            .bearer_auth(access_token)
            .json(body)
            .send()
            .await?;

        if !resp.status().is_success() {
            return Err(map_response_error(resp).await);
        }

        resp.json().await.map_err(BridgeError::from)
    }

    pub async fn sync_recent_items(
        &self,
        access_token: &str,
        limit: i64,
        since: Option<&str>,
    ) -> Result<SyncResponse> {
        let mut query = vec![("limit".to_string(), limit.to_string())];
        if let Some(since) = since {
            query.push(("since".to_string(), since.to_string()));
        }
        let resp = self
            .client
            .get(format!("{}/bridge/v1/messages/sync", self.base_url))
            .bearer_auth(access_token)
            .query(&query)
            .send()
            .await?;

        if !resp.status().is_success() {
            return Err(map_response_error(resp).await);
        }

        resp.json().await.map_err(BridgeError::from)
    }

    pub async fn create_attachment(
        &self,
        access_token: &str,
        mail_id: &str,
        body: &CreateAttachmentBody<'_>,
    ) -> Result<()> {
        let resp = self
            .client
            .post(format!(
                "{}/mail/v1/attachments/by-mail/{}",
                self.base_url, mail_id
            ))
            .bearer_auth(access_token)
            .json(body)
            .timeout(ATTACHMENT_TRANSFER_TIMEOUT)
            .send()
            .await?;

        if !resp.status().is_success() {
            return Err(map_response_error(resp).await);
        }

        Ok(())
    }

    pub async fn list_attachments_for_mail(
        &self,
        access_token: &str,
        mail_id: &str,
        timeout: Option<std::time::Duration>,
    ) -> Result<AttachmentListResponse> {
        let mut req = self
            .client
            .get(format!(
                "{}/mail/v1/attachments/by-mail/{}",
                self.base_url, mail_id
            ))
            .bearer_auth(access_token);
        if let Some(timeout) = timeout {
            req = req.timeout(timeout);
        }
        let resp = req.send().await?;

        if !resp.status().is_success() {
            return Err(map_response_error(resp).await);
        }

        resp.json().await.map_err(BridgeError::from)
    }

    pub async fn list_drafts(
        &self,
        access_token: &str,
        limit: i64,
        cursor: Option<&str>,
    ) -> Result<DraftListResponse> {
        let mut params: Vec<(&str, String)> = vec![("limit", limit.to_string())];
        if let Some(c) = cursor {
            params.push(("cursor", c.to_string()));
        }
        let resp = self.client
            .get(format!("{}/mail/v1/drafts", self.base_url))
            .bearer_auth(access_token)
            .query(&params)
            .send()
            .await?;

        if !resp.status().is_success() {
            return Err(map_response_error(resp).await);
        }

        resp.json().await.map_err(BridgeError::from)
    }

    pub async fn create_draft(
        &self,
        access_token: &str,
        body: &CreateDraftBody<'_>,
    ) -> Result<CreateDraftResponse> {
        let resp = self.client
            .post(format!("{}/mail/v1/drafts", self.base_url))
            .bearer_auth(access_token)
            .json(body)
            .send()
            .await?;

        if !resp.status().is_success() {
            return Err(map_response_error(resp).await);
        }

        resp.json().await.map_err(BridgeError::from)
    }

    pub async fn check_draft_exists(&self, access_token: &str, draft_id: &str) -> Result<()> {
        let resp = self.client
            .get(format!("{}/mail/v1/drafts/{}", self.base_url, draft_id))
            .bearer_auth(access_token)
            .send()
            .await?;

        if !resp.status().is_success() {
            return Err(map_response_error(resp).await);
        }

        Ok(())
    }

    pub async fn delete_draft(&self, access_token: &str, draft_id: &str) -> Result<()> {
        let resp = self.client
            .delete(format!("{}/mail/v1/drafts/{}", self.base_url, draft_id))
            .bearer_auth(access_token)
            .send()
            .await?;

        if !resp.status().is_success() {
            return Err(map_response_error(resp).await);
        }

        Ok(())
    }

    pub async fn get_pq_secret(&self, access_token: &str, key_id: u32) -> Result<PqSecretResponse> {
        self.find_pq_secret(access_token, key_id)
            .await?
            .ok_or_else(|| BridgeError::Api(format!("{}: pq secret not found", reqwest::StatusCode::NOT_FOUND)))
    }

    pub async fn find_pq_secret(&self, access_token: &str, key_id: u32) -> Result<Option<PqSecretResponse>> {
        let resp = self.client
            .get(format!("{}/crypto/v1/ratchet/pq-secret/{}", self.base_url, key_id))
            .bearer_auth(access_token)
            .send()
            .await?;

        if resp.status() == reqwest::StatusCode::NOT_FOUND {
            return Ok(None);
        }
        if !resp.status().is_success() {
            return Err(map_response_error(resp).await);
        }

        resp.json().await.map(Some).map_err(BridgeError::from)
    }

    pub async fn get_ec_prekey_secret(
        &self,
        access_token: &str,
        key_id: u32,
    ) -> Result<Option<EcPrekeySecretResponse>> {
        let resp = self.client
            .get(format!("{}/crypto/v1/keys/ec-prekeys/secret/{}", self.base_url, key_id))
            .bearer_auth(access_token)
            .send()
            .await?;

        if resp.status() == reqwest::StatusCode::NOT_FOUND {
            return Ok(None);
        }
        if !resp.status().is_success() {
            return Err(map_response_error(resp).await);
        }

        resp.json().await.map(Some).map_err(BridgeError::from)
    }

    pub async fn delete_ec_prekey(
        &self,
        access_token: &str,
        key_id: u32,
        password_hash: Option<&str>,
    ) -> Result<PrekeyRemoval> {
        let mut request = self.client
            .delete(format!("{}/crypto/v1/keys/ec-prekeys/{}", self.base_url, key_id))
            .bearer_auth(access_token);
        if let Some(password_hash) = password_hash {
            request = request.json(&serde_json::json!({ "password_hash": password_hash }));
        }
        let resp = request.send().await?;

        let status = resp.status();
        if status.is_success() {
            return Ok(PrekeyRemoval::Removed);
        }
        if status != reqwest::StatusCode::FORBIDDEN {
            return Err(map_response_error(resp).await);
        }
        let body = resp.text().await.unwrap_or_default();
        let code = serde_json::from_str::<serde_json::Value>(&body)
            .ok()
            .and_then(|parsed| parsed.get("code").and_then(|v| v.as_str()).map(str::to_string));
        if code.as_deref() == Some(STEP_UP_REQUIRED_CODE) {
            return Ok(PrekeyRemoval::ProofRequired);
        }
        Err(map_error_parts(status, &body, None))
    }

    pub async fn get_encryption_salt(&self, access_token: &str) -> Result<EncryptionSaltResponse> {
        let resp = self.client
            .get(format!("{}/crypto/v1/encryption/salt", self.base_url))
            .bearer_auth(access_token)
            .send()
            .await?;

        if !resp.status().is_success() {
            return Err(map_response_error(resp).await);
        }

        resp.json().await.map_err(BridgeError::from)
    }

    pub async fn list_own_lane_keys(
        &self,
        access_token: &str,
        identity_public: &str,
    ) -> Result<Vec<OwnLaneKey>> {
        let resp = self.client
            .get(format!("{}/crypto/v1/ratchet/lane-key/own", self.base_url))
            .query(&[("identity", identity_public)])
            .bearer_auth(access_token)
            .send()
            .await?;

        if resp.status() == reqwest::StatusCode::NOT_FOUND {
            return Ok(Vec::new());
        }
        if !resp.status().is_success() {
            return Err(map_response_error(resp).await);
        }

        let listed: OwnLaneKeysResponse = resp.json().await.map_err(BridgeError::from)?;
        Ok(listed.keys)
    }

    pub async fn get_escrow_plaintext(
        &self,
        access_token: &str,
        dedupe_key: &str,
    ) -> Result<Option<EscrowPlaintextResponse>> {
        let resp = self.client
            .get(format!(
                "{}/crypto/v1/ratchet/plaintext/{}",
                self.base_url,
                urlencoding_path(dedupe_key)
            ))
            .bearer_auth(access_token)
            .send()
            .await?;

        if resp.status() == reqwest::StatusCode::NOT_FOUND {
            return Ok(None);
        }
        if !resp.status().is_success() {
            return Err(map_response_error(resp).await);
        }

        resp.json().await.map(Some).map_err(BridgeError::from)
    }

    pub async fn list_mail(
        &self,
        access_token: &str,
        query: &MailListQuery,
    ) -> Result<MailListResponse> {
        self.list_mail_with(access_token, query, true).await
    }

    pub async fn list_mail_with(
        &self,
        access_token: &str,
        query: &MailListQuery,
        include_envelope: bool,
    ) -> Result<MailListResponse> {
        let mut params: Vec<(&str, String)> = Vec::new();
        if !include_envelope {
            params.push(("include_envelope", "false".to_string()));
        }

        if let Some(ref item_type) = query.item_type {
            params.push(("item_type", item_type.clone()));
        }
        if let Some(is_trashed) = query.is_trashed {
            params.push(("is_trashed", is_trashed.to_string()));
        }
        if let Some(is_archived) = query.is_archived {
            params.push(("is_archived", is_archived.to_string()));
        }
        if let Some(is_spam) = query.is_spam {
            params.push(("is_spam", is_spam.to_string()));
        }
        if let Some(limit) = query.limit {
            params.push(("limit", limit.to_string()));
        }
        if let Some(ref cursor) = query.cursor {
            params.push(("cursor", cursor.clone()));
        }
        params.push(("group_by_thread", "false".to_string()));

        let resp = self.client
            .get(format!("{}/bridge/v1/messages", self.base_url))
            .bearer_auth(access_token)
            .query(&params)
            .send()
            .await?;

        if !resp.status().is_success() {
            return Err(map_response_error(resp).await);
        }

        resp.json().await.map_err(BridgeError::from)
    }

    pub async fn fetch_mail_item(&self, access_token: &str, item_id: &str) -> Result<MailItem> {
        let resp = self.client
            .get(format!("{}/bridge/v1/messages/{}", self.base_url, item_id))
            .bearer_auth(access_token)
            .send()
            .await?;

        if !resp.status().is_success() {
            return Err(map_response_error(resp).await);
        }

        resp.json().await.map_err(BridgeError::from)
    }

    pub async fn update_metadata(
        &self,
        access_token: &str,
        item_id: &str,
        encrypted_metadata: &str,
        metadata_nonce: &str,
    ) -> Result<()> {
        let resp = self.client
            .patch(format!("{}/bridge/v1/messages/{}/metadata", self.base_url, item_id))
            .bearer_auth(access_token)
            .json(&serde_json::json!({
                "encrypted_metadata": encrypted_metadata,
                "metadata_nonce": metadata_nonce
            }))
            .send()
            .await?;

        if !resp.status().is_success() {
            return Err(map_response_error(resp).await);
        }

        Ok(())
    }

    pub async fn set_read_status(
        &self,
        access_token: &str,
        item_id: &str,
        is_read: bool,
    ) -> Result<()> {
        let resp = self.client
            .patch(format!("{}/bridge/v1/messages/{}/metadata", self.base_url, item_id))
            .bearer_auth(access_token)
            .json(&serde_json::json!({ "is_read": is_read }))
            .send()
            .await?;

        if !resp.status().is_success() {
            return Err(map_response_error(resp).await);
        }

        Ok(())
    }

    pub const MAX_BULK_METADATA_ITEMS: usize = 100;

    pub async fn bulk_set_mailbox_flags(
        &self,
        access_token: &str,
        item_ids: &[String],
        flags: &serde_json::Value,
    ) -> Result<u64> {
        let items: Vec<serde_json::Value> = item_ids
            .iter()
            .map(|id| {
                let mut item = flags.clone();
                if let Some(obj) = item.as_object_mut() {
                    obj.insert("id".to_string(), serde_json::json!(id));
                }
                item
            })
            .collect();

        let resp = self
            .client
            .patch(format!("{}/bridge/v1/messages/bulk/metadata", self.base_url))
            .bearer_auth(access_token)
            .json(&serde_json::json!({"items": items}))
            .send()
            .await?;

        if !resp.status().is_success() {
            return Err(map_response_error(resp).await);
        }

        let parsed: BulkMetadataResponse = resp.json().await?;
        Ok(parsed.updated_count.max(0) as u64)
    }

    pub async fn set_mailbox_flags(
        &self,
        access_token: &str,
        item_id: &str,
        flags: serde_json::Value,
    ) -> Result<()> {
        let resp = self.client
            .patch(format!("{}/bridge/v1/messages/{}/metadata", self.base_url, item_id))
            .bearer_auth(access_token)
            .json(&flags)
            .send()
            .await?;

        if !resp.status().is_success() {
            return Err(map_response_error(resp).await);
        }

        Ok(())
    }

    pub const MAX_BULK_FOLDER_ITEMS: usize = 100;
    pub const FOLDER_PAGE_LIMIT: i64 = 500;

    pub async fn list_folders(&self, access_token: &str) -> Result<Vec<FolderDefinition>> {
        let mut out = Vec::new();
        let mut offset: i64 = 0;
        loop {
            let resp = self
                .client
                .get(format!("{}/mail/v1/labels", self.base_url))
                .bearer_auth(access_token)
                .query(&[
                    ("include_system", "false".to_string()),
                    ("limit", Self::FOLDER_PAGE_LIMIT.to_string()),
                    ("offset", offset.to_string()),
                ])
                .send()
                .await?;
            if !resp.status().is_success() {
                return Err(map_response_error(resp).await);
            }
            let page: FolderListResponse = resp.json().await?;
            let fetched = page.labels.len() as i64;
            out.extend(page.labels);
            if !page.has_more || fetched == 0 || offset >= 20_000 {
                return Ok(out);
            }
            offset += fetched;
        }
    }

    pub async fn create_folder(&self, access_token: &str, body: &CreateFolderBody<'_>) -> Result<String> {
        let resp = self
            .client
            .post(format!("{}/mail/v1/labels", self.base_url))
            .bearer_auth(access_token)
            .json(body)
            .send()
            .await?;
        if !resp.status().is_success() {
            return Err(map_response_error(resp).await);
        }
        let parsed: CreateFolderResponse = resp.json().await?;
        Ok(parsed.id)
    }

    pub async fn update_folder(
        &self,
        access_token: &str,
        folder_id: &str,
        body: &UpdateFolderBody<'_>,
    ) -> Result<()> {
        let resp = self
            .client
            .put(format!("{}/mail/v1/labels/{}", self.base_url, urlencoding_path(folder_id)))
            .bearer_auth(access_token)
            .json(body)
            .send()
            .await?;
        if !resp.status().is_success() {
            return Err(map_response_error(resp).await);
        }
        Ok(())
    }

    pub async fn delete_folder(&self, access_token: &str, folder_id: &str) -> Result<()> {
        let resp = self
            .client
            .delete(format!("{}/mail/v1/labels/{}", self.base_url, urlencoding_path(folder_id)))
            .bearer_auth(access_token)
            .json(&serde_json::json!({"purge_contents": false}))
            .send()
            .await?;
        if !resp.status().is_success() {
            return Err(map_response_error(resp).await);
        }
        Ok(())
    }

    pub async fn move_to_folder(&self, access_token: &str, item_ids: &[String], label_token: &str) -> Result<()> {
        self.bulk_folder_request(access_token, "bulk/labels", item_ids, label_token).await
    }

    pub async fn remove_from_folder(&self, access_token: &str, item_ids: &[String], label_token: &str) -> Result<()> {
        self.bulk_folder_request(access_token, "bulk/labels/remove", item_ids, label_token).await
    }

    pub async fn list_tags(&self, access_token: &str) -> Result<Vec<TagDefinition>> {
        let mut out = Vec::new();
        let mut offset: i64 = 0;
        loop {
            let resp = self
                .client
                .get(format!("{}/mail/v1/tags", self.base_url))
                .bearer_auth(access_token)
                .query(&[
                    ("limit", Self::FOLDER_PAGE_LIMIT.to_string()),
                    ("offset", offset.to_string()),
                ])
                .send()
                .await?;
            if !resp.status().is_success() {
                return Err(map_response_error(resp).await);
            }
            let page: TagListResponse = resp.json().await?;
            let fetched = page.tags.len() as i64;
            out.extend(page.tags);
            if !page.has_more || fetched == 0 || offset >= 20_000 {
                return Ok(out);
            }
            offset += fetched;
        }
    }

    pub async fn create_tag(&self, access_token: &str, body: &CreateTagBody<'_>) -> Result<String> {
        let resp = self
            .client
            .post(format!("{}/mail/v1/tags", self.base_url))
            .bearer_auth(access_token)
            .json(body)
            .send()
            .await?;
        if !resp.status().is_success() {
            let status = resp.status();
            let text = resp.text().await.unwrap_or_default();
            if is_plan_limit_error(status, &text) {
                return Err(BridgeError::PlanLimit("label limit reached".to_string()));
            }
            return Err(map_error_body(status, &text));
        }
        let parsed: CreateTagResponse = resp.json().await?;
        Ok(parsed.id)
    }

    pub async fn update_tag(&self, access_token: &str, tag_id: &str, body: &UpdateTagBody<'_>) -> Result<()> {
        let resp = self
            .client
            .put(format!("{}/mail/v1/tags/{}", self.base_url, urlencoding_path(tag_id)))
            .bearer_auth(access_token)
            .json(body)
            .send()
            .await?;
        if !resp.status().is_success() {
            return Err(map_response_error(resp).await);
        }
        Ok(())
    }

    pub async fn delete_tag(&self, access_token: &str, tag_id: &str) -> Result<()> {
        let resp = self
            .client
            .delete(format!("{}/mail/v1/tags/{}", self.base_url, urlencoding_path(tag_id)))
            .bearer_auth(access_token)
            .send()
            .await?;
        if !resp.status().is_success() {
            return Err(map_response_error(resp).await);
        }
        Ok(())
    }

    async fn settle(resp: reqwest::Response) -> Result<reqwest::Response> {
        let status = resp.status();
        if status.is_success() {
            return Ok(resp);
        }
        let text = resp.text().await.unwrap_or_default();
        if is_plan_limit_error(status, &text) {
            return Err(BridgeError::PlanLimit("plan limit reached".to_string()));
        }
        Err(map_error_body(status, &text))
    }

    fn mail_rule_url(&self, rule_id: &str) -> String {
        format!("{}/mail/v1/mail-rules/{}", self.base_url, urlencoding_path(rule_id))
    }

    pub async fn list_mail_rules(&self, access_token: &str) -> Result<Vec<serde_json::Value>> {
        #[derive(Deserialize)]
        struct Listed {
            rules: Vec<serde_json::Value>,
        }
        let url = format!("{}/mail/v1/mail-rules", self.base_url);
        let resp = self.client.get(url).bearer_auth(access_token).send().await?;
        Ok(Self::settle(resp).await?.json::<Listed>().await?.rules)
    }

    pub async fn create_mail_rule(&self, access_token: &str, rule: &serde_json::Value) -> Result<String> {
        #[derive(Deserialize)]
        struct Created {
            id: String,
        }
        let url = format!("{}/mail/v1/mail-rules", self.base_url);
        let resp = self.client.post(url).bearer_auth(access_token).json(rule).send().await?;
        Ok(Self::settle(resp).await?.json::<Created>().await?.id)
    }

    pub async fn update_mail_rule(
        &self,
        access_token: &str,
        rule_id: &str,
        change: &serde_json::Value,
    ) -> Result<()> {
        let url = self.mail_rule_url(rule_id);
        let resp = self.client.patch(url).bearer_auth(access_token).json(change).send().await?;
        Self::settle(resp).await.map(drop)
    }

    pub async fn run_mail_rule(&self, access_token: &str, rule_id: &str) -> Result<()> {
        let url = format!("{}/run-on-existing", self.mail_rule_url(rule_id));
        let resp = self.client.post(url).bearer_auth(access_token).send().await?;
        Self::settle(resp).await.map(drop)
    }

    pub async fn delete_mail_rule(&self, access_token: &str, rule_id: &str) -> Result<()> {
        let url = self.mail_rule_url(rule_id);
        let resp = self.client.delete(url).bearer_auth(access_token).send().await?;
        Self::settle(resp).await.map(drop)
    }

    pub async fn vacation_reply(&self, access_token: &str) -> Result<serde_json::Value> {
        let url = format!("{}/mail/v1/vacation_reply", self.base_url);
        let resp = self.client.get(url).bearer_auth(access_token).send().await?;
        Ok(Self::settle(resp).await?.json().await?)
    }

    pub async fn save_vacation_reply(&self, access_token: &str, reply: &serde_json::Value) -> Result<()> {
        let url = format!("{}/mail/v1/vacation_reply", self.base_url);
        let resp = self.client.post(url).bearer_auth(access_token).json(reply).send().await?;
        Self::settle(resp).await.map(drop)
    }

    pub async fn stop_vacation_reply(&self, access_token: &str) -> Result<()> {
        let url = format!("{}/mail/v1/vacation_reply/toggle", self.base_url);
        let off = serde_json::json!({"is_enabled": false});
        let resp = self.client.patch(url).bearer_auth(access_token).json(&off).send().await?;
        Self::settle(resp).await.map(drop)
    }

    fn alias_url(&self, alias_id: &str) -> String {
        format!("{}/addresses/v1/aliases/{}", self.base_url, urlencoding_path(alias_id))
    }

    pub async fn update_alias(
        &self,
        access_token: &str,
        alias_id: &str,
        change: &serde_json::Value,
    ) -> Result<()> {
        let url = self.alias_url(alias_id);
        let resp = self.client.patch(url).bearer_auth(access_token).json(change).send().await?;
        Self::settle(resp).await.map(drop)
    }

    pub async fn delete_alias(&self, access_token: &str, alias_id: &str) -> Result<()> {
        let url = self.alias_url(alias_id);
        let resp = self.client.delete(url).bearer_auth(access_token).send().await?;
        Self::settle(resp).await.map(drop)
    }

    pub async fn add_tag(&self, access_token: &str, item_ids: &[String], tag_token: &str) -> Result<()> {
        self.bulk_tag_request(access_token, "bulk/tags", item_ids, tag_token).await
    }

    pub async fn remove_tag(&self, access_token: &str, item_ids: &[String], tag_token: &str) -> Result<()> {
        self.bulk_tag_request(access_token, "bulk/tags/remove", item_ids, tag_token).await
    }

    async fn bulk_tag_request(
        &self,
        access_token: &str,
        route: &str,
        item_ids: &[String],
        tag_token: &str,
    ) -> Result<()> {
        for chunk in item_ids.chunks(Self::MAX_BULK_FOLDER_ITEMS) {
            let resp = self
                .client
                .post(format!("{}/bridge/v1/messages/{}", self.base_url, route))
                .bearer_auth(access_token)
                .json(&serde_json::json!({"ids": chunk, "tag_token": tag_token}))
                .send()
                .await?;
            if !resp.status().is_success() {
                return Err(map_response_error(resp).await);
            }
        }
        Ok(())
    }

    async fn bulk_folder_request(
        &self,
        access_token: &str,
        route: &str,
        item_ids: &[String],
        label_token: &str,
    ) -> Result<()> {
        for chunk in item_ids.chunks(Self::MAX_BULK_FOLDER_ITEMS) {
            let resp = self
                .client
                .post(format!("{}/bridge/v1/messages/{}", self.base_url, route))
                .bearer_auth(access_token)
                .json(&serde_json::json!({"ids": chunk, "label_token": label_token}))
                .send()
                .await?;
            if !resp.status().is_success() {
                return Err(map_response_error(resp).await);
            }
        }
        Ok(())
    }

    pub async fn list_folder_mail(
        &self,
        access_token: &str,
        label_token: &str,
        limit: i64,
        offset: i64,
    ) -> Result<MailListResponse> {
        self.list_folder_mail_with(access_token, label_token, limit, offset, true)
            .await
    }

    pub async fn list_folder_mail_with(
        &self,
        access_token: &str,
        label_token: &str,
        limit: i64,
        offset: i64,
        include_envelope: bool,
    ) -> Result<MailListResponse> {
        let mut params = vec![
            ("label_token", label_token.to_string()),
            ("limit", limit.to_string()),
            ("offset", offset.to_string()),
        ];
        if !include_envelope {
            params.push(("include_envelope", "false".to_string()));
        }
        let resp = self
            .client
            .get(format!("{}/bridge/v1/messages", self.base_url))
            .bearer_auth(access_token)
            .query(&params)
            .send()
            .await?;
        if !resp.status().is_success() {
            return Err(map_response_error(resp).await);
        }
        resp.json().await.map_err(BridgeError::from)
    }

    pub async fn send_mail(
        &self,
        access_token: &str,
        body: &serde_json::Value,
    ) -> Result<()> {
        let mut stripped = None;
        if body.get(crate::crypto::internal_send::SELF_TO_PLACEHOLDER).is_some() {
            let mut copy = body.clone();
            crate::crypto::internal_send::take_self_to_placeholder(&mut copy);
            stripped = Some(copy);
        }
        let body = stripped.as_ref().unwrap_or(body);
        let resp = self.client
            .post(format!("{}/bridge/v1/send", self.base_url))
            .bearer_auth(access_token)
            .json(body)
            .timeout(SEND_MAIL_TIMEOUT)
            .send()
            .await?;

        if !resp.status().is_success() {
            return Err(map_response_error(resp).await);
        }

        Ok(())
    }

    pub async fn link_thread(
        &self,
        access_token: &str,
        item_id: &str,
        thread_token: &str,
    ) -> Result<()> {
        let resp = self.client
            .put(format!("{}/bridge/v1/messages/{}/thread", self.base_url, item_id))
            .bearer_auth(access_token)
            .json(&serde_json::json!({ "thread_token": thread_token }))
            .send()
            .await?;

        if !resp.status().is_success() {
            return Err(map_response_error(resp).await);
        }

        Ok(())
    }

    pub async fn get_mail_stats(&self, access_token: &str) -> Result<serde_json::Value> {
        let resp = self.client
            .get(format!("{}/bridge/v1/messages/stats", self.base_url))
            .bearer_auth(access_token)
            .send()
            .await?;

        if !resp.status().is_success() {
            return Err(map_response_error(resp).await);
        }

        resp.json().await.map_err(BridgeError::from)
    }

    pub async fn list_aliases_page(
        &self,
        access_token: &str,
        limit: u32,
        offset: u32,
    ) -> Result<AliasListResponse> {
        let resp = self.client
            .get(format!("{}/addresses/v1/aliases", self.base_url))
            .bearer_auth(access_token)
            .query(&[("limit", limit.to_string()), ("offset", offset.to_string())])
            .send()
            .await?;

        if !resp.status().is_success() {
            return Err(map_response_error(resp).await);
        }

        resp.json().await.map_err(BridgeError::from)
    }

    // Mirrors list_all_aliases (aliases.ts): paginate until has_more is false.
    pub async fn list_all_aliases(&self, access_token: &str) -> Result<Vec<AliasResponse>> {
        const PAGE_SIZE: u32 = 100;
        const MAX_PAGES: u32 = 100;
        let mut aliases: Vec<AliasResponse> = Vec::new();
        let mut offset = 0u32;

        for _ in 0..MAX_PAGES {
            let page = self.list_aliases_page(access_token, PAGE_SIZE, offset).await?;
            let count = page.aliases.len();
            aliases.extend(page.aliases);
            if !page.has_more || count == 0 {
                break;
            }
            offset += PAGE_SIZE;
        }

        Ok(aliases)
    }

    pub async fn list_domains(&self, access_token: &str) -> Result<DomainListResponse> {
        let resp = self.client
            .get(format!("{}/addresses/v1/domains", self.base_url))
            .bearer_auth(access_token)
            .send()
            .await?;

        if !resp.status().is_success() {
            return Err(map_response_error(resp).await);
        }

        resp.json().await.map_err(BridgeError::from)
    }

    pub async fn get_domain_dns_records(
        &self,
        access_token: &str,
        domain_id: &str,
    ) -> Result<DomainDnsRecordsResponse> {
        let resp = self.client
            .get(format!(
                "{}/addresses/v1/domains/{}/dns-records",
                self.base_url,
                urlencoding_path(domain_id)
            ))
            .bearer_auth(access_token)
            .send()
            .await?;

        if !resp.status().is_success() {
            return Err(map_response_error(resp).await);
        }

        resp.json().await.map_err(BridgeError::from)
    }

    pub async fn check_domain(
        &self,
        access_token: &str,
        domain_id: &str,
        timeout: std::time::Duration,
    ) -> Result<DomainCheckResponse> {
        let resp = self.client
            .post(format!(
                "{}/addresses/v1/domains/{}/verify",
                self.base_url,
                urlencoding_path(domain_id)
            ))
            .bearer_auth(access_token)
            .timeout(timeout)
            .json(&serde_json::json!({}))
            .send()
            .await?;

        if !resp.status().is_success() {
            return Err(map_response_error(resp).await);
        }

        resp.json().await.map_err(BridgeError::from)
    }

    pub async fn list_domain_addresses(
        &self,
        access_token: &str,
        domain_id: &str,
    ) -> Result<DomainAddressListResponse> {
        let resp = self.client
            .get(format!("{}/addresses/v1/domains/{}/addresses", self.base_url, domain_id))
            .bearer_auth(access_token)
            .send()
            .await?;

        if !resp.status().is_success() {
            return Err(map_response_error(resp).await);
        }

        resp.json().await.map_err(BridgeError::from)
    }

    pub async fn list_contacts(
        &self,
        access_token: &str,
        limit: u32,
        cursor: Option<&str>,
    ) -> Result<ContactListResponse> {
        let mut request = self
            .client
            .get(format!("{}/contacts/v1", self.base_url))
            .bearer_auth(access_token)
            .query(&[("limit", limit.to_string())]);

        if let Some(cursor) = cursor {
            request = request.query(&[("cursor", cursor)]);
        }

        let resp = request.send().await?;

        if !resp.status().is_success() {
            return Err(map_response_error(resp).await);
        }

        resp.json().await.map_err(BridgeError::from)
    }

    pub async fn get_contact(
        &self,
        access_token: &str,
        contact_id: &str,
    ) -> Result<Option<ContactRecord>> {
        let resp = self
            .client
            .get(format!(
                "{}/contacts/v1/{}",
                self.base_url,
                urlencoding_path(contact_id)
            ))
            .bearer_auth(access_token)
            .send()
            .await?;

        if resp.status() == reqwest::StatusCode::NOT_FOUND {
            return Ok(None);
        }
        if !resp.status().is_success() {
            return Err(map_response_error(resp).await);
        }

        resp.json().await.map(Some).map_err(BridgeError::from)
    }

    pub async fn get_vault(&self, access_token: &str) -> Result<Option<VaultRecord>> {
        let resp = self
            .client
            .get(format!("{}/crypto/v1/keys/vault", self.base_url))
            .bearer_auth(access_token)
            .send()
            .await?;

        if resp.status() == reqwest::StatusCode::NOT_FOUND {
            return Ok(None);
        }
        if !resp.status().is_success() {
            return Err(map_response_error(resp).await);
        }

        resp.json().await.map(Some).map_err(BridgeError::from)
    }

    pub async fn list_storage_key_wraps(
        &self,
        access_token: &str,
    ) -> Result<Option<Vec<StorageKeyWrap>>> {
        let resp = self
            .client
            .get(format!("{}/core/v1/auth/me/storage-key-wraps", self.base_url))
            .bearer_auth(access_token)
            .send()
            .await?;

        let status = resp.status();
        if status == reqwest::StatusCode::NOT_FOUND
            || status == reqwest::StatusCode::TOO_MANY_REQUESTS
        {
            return Ok(None);
        }
        if !status.is_success() {
            return Err(map_response_error(resp).await);
        }

        let list: StorageKeyWrapList = resp.json().await.map_err(BridgeError::from)?;
        Ok(Some(list.wraps))
    }

    pub async fn create_contact(
        &self,
        access_token: &str,
        body: &CreateContactRequest,
    ) -> Result<CreateContactResponse> {
        let resp = self
            .client
            .post(format!("{}/contacts/v1", self.base_url))
            .bearer_auth(access_token)
            .json(body)
            .send()
            .await?;

        if !resp.status().is_success() {
            return Err(map_response_error(resp).await);
        }

        resp.json().await.map_err(BridgeError::from)
    }

    pub async fn update_contact(
        &self,
        access_token: &str,
        contact_id: &str,
        body: &UpdateContactRequest,
    ) -> Result<()> {
        let resp = self
            .client
            .put(format!(
                "{}/contacts/v1/{}",
                self.base_url,
                urlencoding_path(contact_id)
            ))
            .bearer_auth(access_token)
            .json(body)
            .send()
            .await?;

        if !resp.status().is_success() {
            return Err(map_response_error(resp).await);
        }

        Ok(())
    }

    pub async fn delete_contact(&self, access_token: &str, contact_id: &str) -> Result<()> {
        let resp = self
            .client
            .delete(format!(
                "{}/contacts/v1/{}",
                self.base_url,
                urlencoding_path(contact_id)
            ))
            .bearer_auth(access_token)
            .send()
            .await?;

        if !resp.status().is_success() {
            return Err(map_response_error(resp).await);
        }

        Ok(())
    }

    pub async fn one_click_unsubscribe(&self, access_token: &str, url: &str) -> Result<bool> {
        let resp = self
            .client
            .post(format!("{}/mail/v1/subscriptions/proxy-unsubscribe", self.base_url))
            .bearer_auth(access_token)
            .json(&serde_json::json!({
                "method": "one-click",
                "url": url,
                "list_unsubscribe_post": "List-Unsubscribe=One-Click",
            }))
            .send()
            .await?;

        if !resp.status().is_success() {
            return Err(map_response_error(resp).await);
        }

        let answer: serde_json::Value = resp.json().await?;
        Ok(answer["success"] == true)
    }

    pub async fn list_blocked_senders(&self, access_token: &str) -> Result<Vec<BlockedSender>> {
        let resp = self
            .client
            .get(format!("{}/contacts/v1/blocked_senders", self.base_url))
            .bearer_auth(access_token)
            .send()
            .await?;

        if !resp.status().is_success() {
            return Err(map_response_error(resp).await);
        }

        let list: BlockedSenders = resp.json().await?;
        Ok(list.blocked_senders)
    }

    pub async fn block_sender(&self, access_token: &str, body: &serde_json::Value) -> Result<()> {
        let resp = self
            .client
            .post(format!("{}/contacts/v1/blocked_senders", self.base_url))
            .bearer_auth(access_token)
            .json(body)
            .send()
            .await?;

        if !resp.status().is_success() {
            return Err(map_response_error(resp).await);
        }

        Ok(())
    }

    pub async fn unblock_sender(&self, access_token: &str, sender_token: &str) -> Result<()> {
        let resp = self
            .client
            .delete(format!("{}/contacts/v1/blocked_senders", self.base_url))
            .query(&[("sender_token", sender_token)])
            .bearer_auth(access_token)
            .send()
            .await?;

        if !resp.status().is_success() {
            return Err(map_response_error(resp).await);
        }

        Ok(())
    }
}

#[derive(Debug, Clone, serde::Deserialize)]
pub struct BlockedSender {
    pub sender_token: String,
    #[serde(default)]
    pub sender_hash: Option<String>,
    #[serde(default)]
    pub is_domain: bool,
}

#[derive(serde::Deserialize)]
struct BlockedSenders {
    blocked_senders: Vec<BlockedSender>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::extract::Path as AxumPath;
    use axum::http::StatusCode;
    use axum::response::IntoResponse;
    use axum::{routing::get, routing::patch, routing::post, Json, Router};
    use std::sync::Arc;
    use tokio::sync::Mutex as TokioMutex;

    async fn spawn(app: Router) -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        format!("http://127.0.0.1:{}", port)
    }

    fn sample_item_json(id: &str) -> serde_json::Value {
        serde_json::json!({
            "id": id,
            "item_type": "received",
            "encrypted_envelope": "ZW52",
            "envelope_nonce": "",
            "folder_token": "tok",
            "is_external": false,
            "created_at": "2026-06-14T00:00:00Z"
        })
    }

    #[tokio::test]
    async fn a_turned_off_sending_address_explains_itself() {
        let app = Router::new().route(
            "/bridge/v1/send",
            post(|| async {
                (
                    StatusCode::FORBIDDEN,
                    Json(serde_json::json!({
                        "error": "Sending from this alias is disabled. First enable it.",
                        "code": "ALIAS_SENDING_DISABLED"
                    })),
                )
                    .into_response()
            }),
        );
        let base = spawn(app).await;
        let client = ApiClient::new_with_base_url(&base);
        let err = client
            .send_mail("token", &serde_json::json!({"to": ["a@example.com"]}))
            .await
            .unwrap_err();
        match &err {
            BridgeError::SendingDisabled(msg) => {
                assert_eq!(msg, crate::error::SENDING_DISABLED_TEXT);
            }
            other => panic!("expected SendingDisabled, got {:?}", other),
        }
        assert_eq!(err.to_string(), "Sending from this alias is disabled. First enable it.");
    }

    async fn limited_send_error(details: serde_json::Value) -> BridgeError {
        let mut body = serde_json::json!({
            "error": "Sending is limited",
            "code": "SENDING_LIMITED"
        });
        if !details.is_null() {
            body["details"] = details;
        }
        let app = Router::new().route(
            "/bridge/v1/send",
            post(move || {
                let body = body.clone();
                async move { (StatusCode::FORBIDDEN, Json(body)).into_response() }
            }),
        );
        let base = spawn(app).await;
        ApiClient::new_with_base_url(&base)
            .send_mail("token", &serde_json::json!({"to": ["a@example.com"]}))
            .await
            .unwrap_err()
    }

    #[tokio::test]
    async fn a_limited_send_explains_how_to_continue() {
        for details in [
            serde_json::Value::Null,
            serde_json::json!({
                "upgrade_url": "https://app.astermail.org/settings/billing",
                "can_verify_by_upgrade": true
            }),
        ] {
            let err = limited_send_error(details).await;
            assert!(matches!(err, BridgeError::SendingLimited(_)), "{:?}", err);
            assert_eq!(
                err.to_string(),
                "Sending is limited. Upgrade to a paid plan to verify your account."
            );
            assert!(crate::account_state::classify_error(&err).is_none());
        }
    }

    #[tokio::test]
    async fn a_limited_send_never_suggests_an_upgrade_that_does_not_apply() {
        let err = limited_send_error(serde_json::json!({"can_verify_by_upgrade": false})).await;
        assert!(matches!(err, BridgeError::SendingLimited(_)), "{:?}", err);
        assert_eq!(err.to_string(), "Sending is limited.");
    }

    #[test]
    fn a_send_without_a_required_key_explains_the_setting() {
        let body = serde_json::json!({
            "error": "Require encryption is on and Aster found no public key for bob@example.com."
        })
        .to_string();
        let err = map_error_body(reqwest::StatusCode::BAD_REQUEST, &body);
        assert!(matches!(err, BridgeError::EncryptionRequired(_)), "{:?}", err);
        assert_eq!(err.to_string(), crate::error::ENCRYPTION_REQUIRED_TEXT);
        let other = map_error_body(reqwest::StatusCode::BAD_REQUEST, r#"{"error":"subject too long"}"#);
        assert!(matches!(other, BridgeError::Api(_)), "{:?}", other);
    }

    fn refused_with(code: &str, reason: serde_json::Value) -> BridgeError {
        let body = serde_json::json!({"error": reason, "code": code}).to_string();
        map_error_body(reqwest::StatusCode::BAD_REQUEST, &body)
    }

    #[test]
    fn each_recipient_key_code_has_its_own_error_and_text() {
        for (code, own_text, can_retry) in [
            (
                "ENCRYPTED_RECIPIENT_UNAVAILABLE",
                crate::error::RECIPIENT_LOOKUP_UNAVAILABLE_TEXT,
                true,
            ),
            ("RECIPIENT_KEY_WITHDRAWN", crate::error::RECIPIENT_KEY_WITHDRAWN_TEXT, false),
            ("RECIPIENT_KEY_UNUSABLE", crate::error::RECIPIENT_KEY_UNUSABLE_TEXT, false),
            ("RECIPIENT_KEY_TOO_WEAK", crate::error::RECIPIENT_KEY_TOO_WEAK_TEXT, false),
        ] {
            let named = "Nothing was sent to bob@example.com.";
            for (reason, shown) in [
                (serde_json::json!(named), named),
                (serde_json::json!(format!("  {named}\r\n")), named),
                (serde_json::Value::Null, own_text),
                (serde_json::json!(" "), own_text),
                (serde_json::json!("a".repeat(301)), own_text),
            ] {
                let error = refused_with(code, reason);
                assert_eq!(
                    matches!(error, BridgeError::RecipientLookupUnavailable(_)),
                    can_retry,
                    "{code}: {error:?}"
                );
                assert_eq!(
                    matches!(error, BridgeError::RecipientKeyRefused(_)),
                    !can_retry,
                    "{code}: {error:?}"
                );
                assert_eq!(error.to_string(), shown, "{code}");
                assert!(crate::account_state::classify_error(&error).is_none(), "{code}");
            }
        }
        let other = refused_with("SOMETHING_ELSE", serde_json::json!("no"));
        assert!(matches!(other, BridgeError::Api(_)), "{other:?}");
    }

    #[test]
    fn a_line_break_in_a_recipient_key_reason_becomes_a_space() {
        let error = refused_with("RECIPIENT_KEY_WITHDRAWN", serde_json::json!("one\r\n250 OK"));
        assert_eq!(error.to_string(), "one  250 OK");
    }

    #[tokio::test]
    async fn the_encryption_setting_must_be_present_in_the_answer() {
        for (answer, expected) in [
            (serde_json::json!({"require_encryption": true}), Some(true)),
            (serde_json::json!({"require_encryption": false}), Some(false)),
            (serde_json::json!({}), None),
        ] {
            let app = Router::new().route(
                "/settings/v1/encryption",
                axum::routing::get(move || async move { Json(answer) }),
            );
            let base = spawn(app).await;
            let client = ApiClient::new_with_base_url(&base);
            assert_eq!(client.get_require_encryption("token").await.ok(), expected);
        }
    }

    #[tokio::test]
    async fn other_forbidden_sends_keep_their_old_mapping() {
        let app = Router::new().route(
            "/bridge/v1/send",
            post(|| async {
                (StatusCode::FORBIDDEN, Json(serde_json::json!({"error": "nope", "code": "SOMETHING_ELSE"})))
                    .into_response()
            }),
        );
        let base = spawn(app).await;
        let client = ApiClient::new_with_base_url(&base);
        let err = client
            .send_mail("token", &serde_json::json!({}))
            .await
            .unwrap_err();
        assert!(!matches!(err, BridgeError::SendingDisabled(_)), "{:?}", err);
    }

    #[tokio::test]
    async fn sending_blocks_parse_from_the_server() {
        let app = Router::new().route(
            "/addresses/v1/aliases/sending-blocks",
            get(|| async {
                Json(serde_json::json!({
                    "alias_ids": ["11111111-aaaa-4aaa-8aaa-000000000001"],
                    "domain_address_ids": []
                }))
            }),
        );
        let base = spawn(app).await;
        let client = ApiClient::new_with_base_url(&base);
        let blocks = client.get_sending_blocks("token").await.unwrap();
        assert!(!blocks.primary);
        assert_eq!(blocks.alias_ids, vec!["11111111-aaaa-4aaa-8aaa-000000000001".to_string()]);
        assert!(blocks.domain_address_ids.is_empty());
    }

    #[tokio::test]
    async fn username_path_segments_are_percent_encoded() {
        let seen: Arc<TokioMutex<Vec<String>>> = Arc::new(TokioMutex::new(Vec::new()));
        let record = |seen: Arc<TokioMutex<Vec<String>>>| {
            move |AxumPath(username): AxumPath<String>| {
                let seen = seen.clone();
                async move {
                    seen.lock().await.push(username);
                    StatusCode::NOT_FOUND
                }
            }
        };
        let app = Router::new()
            .route(
                "/crypto/v1/ratchet/prekey-bundle/:username",
                get(record(seen.clone())),
            )
            .route("/crypto/v1/keys/public/:username", get(record(seen.clone())));
        let base = spawn(app).await;
        let client = ApiClient::new_with_base_url(&base);
        let hostile = "../../admin/v1/users?role=admin#x y%2e";

        let _ = client.get_prekey_bundle("tok", hostile, "a@example.com").await;
        let _ = client.find_prekey_bundle("tok", hostile, "a@example.com").await;
        let _ = client.lookup_recipient_key("tok", hostile, "a@example.com").await;

        let seen = seen.lock().await;
        assert_eq!(seen.len(), 3);
        assert!(seen.iter().all(|username| username == hostile));
    }

    #[tokio::test]
    async fn every_prekey_bundle_fetch_names_the_crypto_version() {
        use axum::extract::Query;
        use std::collections::HashMap;

        let seen: Arc<TokioMutex<Vec<HashMap<String, String>>>> = Arc::new(TokioMutex::new(Vec::new()));
        let cap = seen.clone();
        let app = Router::new().route(
            "/crypto/v1/ratchet/prekey-bundle/:username",
            get(move |Query(query): Query<HashMap<String, String>>| {
                let cap = cap.clone();
                async move {
                    cap.lock().await.push(query);
                    StatusCode::NOT_FOUND
                }
            }),
        );
        let base = spawn(app).await;
        let client = ApiClient::new_with_base_url(&base);

        let _ = client.get_prekey_bundle("tok", "bob", "bob@astermail.org").await;
        let _ = client.find_prekey_bundle("tok", "bob", "bob@astermail.org").await;
        let _ = client
            .find_prekey_bundle_in_scope("tok", "bob", "bob@astermail.org", true)
            .await;
        let _ = client.find_prekey_bundle_in_scope("tok", "bob", "", true).await;

        let seen = seen.lock().await;
        assert_eq!(seen.len(), 4);
        for query in seen.iter() {
            assert_eq!(
                query.get(CRYPTO_VERSION_PARAM).map(String::as_str),
                Some(CRYPTO_VERSION.to_string().as_str())
            );
        }
        assert_eq!(seen[0].get("email").map(String::as_str), Some("bob@astermail.org"));
        assert_eq!(seen[2].get("scope").map(String::as_str), Some("address"));
        assert!(!seen[3].contains_key("scope"));
        assert_eq!(CRYPTO_VERSION, 1);
    }

    #[test]
    fn every_backend_request_carries_the_vault_level() {
        let headers = default_headers();
        assert_eq!(
            headers.get(VAULT_LEVEL_HEADER).and_then(|v| v.to_str().ok()),
            Some("2")
        );
        assert_eq!(headers.get_all(VAULT_LEVEL_HEADER).iter().count(), 1);
        assert_eq!(headers[CLIENT_LEVEL_HEADER], "1");
        assert_eq!(headers.get_all(CLIENT_LEVEL_HEADER).iter().count(), 1);
    }

    #[tokio::test]
    async fn vault_level_header_reaches_the_server() {
        let seen: Arc<TokioMutex<Vec<Option<String>>>> = Arc::new(TokioMutex::new(Vec::new()));
        let cap = seen.clone();
        let app = Router::new().route(
            "/crypto/v1/keys/vault",
            get(move |headers: axum::http::HeaderMap| {
                let cap = cap.clone();
                async move {
                    assert_eq!(headers["x-aster-client-level"], "1");
                    cap.lock().await.push(
                        headers
                            .get("x-aster-vault-level")
                            .and_then(|v| v.to_str().ok())
                            .map(str::to_string),
                    );
                    Json(serde_json::json!({
                        "encrypted_vault": "ZW5j",
                        "vault_nonce": "bm9uY2U=",
                        "vault_format": 2,
                        "vault_sha256": "x",
                        "vault_kdf_iterations": 600000
                    }))
                }
            }),
        );
        let base = spawn(app).await;
        let client = ApiClient::new_with_base_url(&base);
        let vault = client.get_vault("tok").await.unwrap().unwrap();
        assert_eq!(vault.encrypted_vault, "ZW5j");
        assert_eq!(vault.vault_nonce, "bm9uY2U=");
        assert_eq!(vault.vault_kdf_iterations, Some(600_000));
        assert_eq!(seen.lock().await.as_slice(), &[Some("2".to_string())]);
    }

    #[tokio::test]
    async fn storage_key_wraps_parse_and_rate_limit_is_not_an_error() {
        let app = Router::new().route(
            "/core/v1/auth/me/storage-key-wraps",
            get(|| async {
                Json(serde_json::json!({
                    "wraps": [{
                        "key_id": "00112233445566778899aabbccddeeff",
                        "wrap": "d3JhcA==",
                        "nonce": null,
                        "identity_fingerprint": "ZnA=",
                        "created_at": "2026-11-06T12:00:00Z"
                    }]
                }))
            }),
        );
        let base = spawn(app).await;
        let client = ApiClient::new_with_base_url(&base);
        let wraps = client.list_storage_key_wraps("tok").await.unwrap().unwrap();
        assert_eq!(wraps.len(), 1);
        assert_eq!(wraps[0].key_id, "00112233445566778899aabbccddeeff");
        assert!(wraps[0].nonce.is_none());

        let limited = Router::new().route(
            "/core/v1/auth/me/storage-key-wraps",
            get(|| async { (StatusCode::TOO_MANY_REQUESTS, "slow down") }),
        );
        let base = spawn(limited).await;
        let client = ApiClient::new_with_base_url(&base);
        assert!(client.list_storage_key_wraps("tok").await.unwrap().is_none());

        let missing = spawn(Router::new()).await;
        let client = ApiClient::new_with_base_url(&missing);
        assert!(client.list_storage_key_wraps("tok").await.unwrap().is_none());
        assert!(client.get_vault("tok").await.unwrap().is_none());
    }

    #[tokio::test]
    async fn list_mail_parses_200_json_list() {
        let body = serde_json::json!({
            "items": [sample_item_json("msg-a"), sample_item_json("msg-b")],
            "total": 2,
            "has_more": false,
            "next_cursor": serde_json::Value::Null
        });
        let app = Router::new().route(
            "/bridge/v1/messages",
            get(move || {
                let body = body.clone();
                async move { Json(body) }
            }),
        );
        let base = spawn(app).await;
        let client = ApiClient::new_with_base_url(&base);
        let q = MailListQuery {
            item_type: Some("received".to_string()),
            is_trashed: None,
            is_archived: None,
            is_spam: None,
            limit: Some(100),
            cursor: None,
        };
        let resp = client.list_mail("tok", &q).await.unwrap();
        assert_eq!(resp.total, 2);
        assert!(!resp.has_more);
        assert_eq!(resp.items.len(), 2);
        assert_eq!(resp.items[0].id, "msg-a");
        assert_eq!(resp.items[1].id, "msg-b");
    }

    #[tokio::test]
    async fn list_mail_forwards_query_params() {
        let seen: Arc<TokioMutex<Vec<(String, String)>>> = Arc::new(TokioMutex::new(Vec::new()));
        let cap = seen.clone();
        let app = Router::new().route(
            "/bridge/v1/messages",
            get(move |axum::extract::RawQuery(raw): axum::extract::RawQuery| {
                let cap = cap.clone();
                async move {
                    let raw = raw.unwrap_or_default();
                    let mut pairs = Vec::new();
                    for kv in raw.split('&') {
                        if let Some((k, v)) = kv.split_once('=') {
                            pairs.push((k.to_string(), v.to_string()));
                        }
                    }
                    *cap.lock().await = pairs;
                    Json(serde_json::json!({
                        "items": [],
                        "total": 0,
                        "has_more": false,
                        "next_cursor": null
                    }))
                }
            }),
        );
        let base = spawn(app).await;
        let client = ApiClient::new_with_base_url(&base);
        let q = MailListQuery {
            item_type: None,
            is_trashed: Some(true),
            is_archived: None,
            is_spam: None,
            limit: Some(50),
            cursor: Some("cur1".to_string()),
        };
        let _ = client.list_mail("tok", &q).await.unwrap();
        let pairs = seen.lock().await.clone();
        assert!(pairs.iter().any(|(k, v)| k == "is_trashed" && v == "true"));
        assert!(pairs.iter().any(|(k, v)| k == "limit" && v == "50"));
        assert!(pairs.iter().any(|(k, v)| k == "cursor" && v == "cur1"));
        assert!(pairs.iter().any(|(k, v)| k == "group_by_thread" && v == "false"));
        assert!(!pairs.iter().any(|(k, _)| k == "item_type"));
    }

    #[tokio::test]
    async fn list_mail_sends_bearer_token() {
        let seen: Arc<TokioMutex<Option<String>>> = Arc::new(TokioMutex::new(None));
        let cap = seen.clone();
        let app = Router::new().route(
            "/bridge/v1/messages",
            get(move |headers: axum::http::HeaderMap| {
                let cap = cap.clone();
                async move {
                    let auth = headers
                        .get("authorization")
                        .and_then(|v| v.to_str().ok())
                        .map(|s| s.to_string());
                    *cap.lock().await = auth;
                    Json(serde_json::json!({
                        "items": [],
                        "total": 0,
                        "has_more": false,
                        "next_cursor": null
                    }))
                }
            }),
        );
        let base = spawn(app).await;
        let client = ApiClient::new_with_base_url(&base);
        let q = MailListQuery {
            item_type: None,
            is_trashed: None,
            is_archived: None,
            is_spam: None,
            limit: None,
            cursor: None,
        };
        let _ = client.list_mail("secret-token", &q).await.unwrap();
        let auth = seen.lock().await.clone();
        assert_eq!(auth.as_deref(), Some("Bearer secret-token"));
    }

    #[tokio::test]
    async fn fetch_mail_item_parses_single_item() {
        let app = Router::new().route(
            "/bridge/v1/messages/:id",
            get(|AxumPath(id): AxumPath<String>| async move { Json(sample_item_json(&id)) }),
        );
        let base = spawn(app).await;
        let client = ApiClient::new_with_base_url(&base);
        let item = client.fetch_mail_item("tok", "msg-xyz").await.unwrap();
        assert_eq!(item.id, "msg-xyz");
        assert_eq!(item.item_type, "received");
    }

    #[tokio::test]
    async fn unauthorized_maps_to_api_error() {
        let app = Router::new().route(
            "/bridge/v1/messages/:id",
            get(|| async { (StatusCode::UNAUTHORIZED, "no token").into_response() }),
        );
        let base = spawn(app).await;
        let client = ApiClient::new_with_base_url(&base);
        let err = client.fetch_mail_item("tok", "msg-1").await.unwrap_err();
        match err {
            BridgeError::Api(msg) => assert!(msg.contains("401")),
            other => panic!("expected Api error, got {:?}", other),
        }
    }

    #[tokio::test]
    async fn forbidden_plain_maps_to_api_error() {
        let app = Router::new().route(
            "/bridge/v1/messages/:id",
            get(|| async { (StatusCode::FORBIDDEN, "denied").into_response() }),
        );
        let base = spawn(app).await;
        let client = ApiClient::new_with_base_url(&base);
        let err = client.fetch_mail_item("tok", "msg-1").await.unwrap_err();
        match err {
            BridgeError::Api(msg) => assert!(msg.contains("403")),
            other => panic!("expected Api error, got {:?}", other),
        }
    }

    #[tokio::test]
    async fn forbidden_plan_upgrade_maps_to_plan_upgrade_required() {
        let app = Router::new().route(
            "/core/v1/billing/plan",
            get(|| async {
                (
                    StatusCode::FORBIDDEN,
                    Json(serde_json::json!({
                        "error": "plan_upgrade_required",
                        "message": "Star plan needed"
                    })),
                )
                    .into_response()
            }),
        );
        let base = spawn(app).await;
        let client = ApiClient::new_with_base_url(&base);
        let err = client.get_plan_info("tok").await.unwrap_err();
        match err {
            BridgeError::PlanUpgradeRequired(msg) => assert_eq!(msg, "Star plan needed"),
            other => panic!("expected PlanUpgradeRequired, got {:?}", other),
        }
    }

    #[tokio::test]
    async fn client_upgrade_required_maps_for_426_and_409() {
        for status in [StatusCode::UPGRADE_REQUIRED, StatusCode::CONFLICT] {
            let app = Router::new().route(
                "/core/v1/billing/plan",
                get(move || async move {
                    (
                        status,
                        Json(serde_json::json!({
                            "error": "Update the app to continue.",
                            "code": "CLIENT_UPGRADE_REQUIRED"
                        })),
                    )
                        .into_response()
                }),
            );
            let base = spawn(app).await;
            let client = ApiClient::new_with_base_url(&base);
            let err = client.get_plan_info("tok").await.unwrap_err();
            match &err {
                BridgeError::ClientUpgradeRequired(msg) => assert_eq!(msg, UPDATE_REQUIRED),
                other => panic!("expected ClientUpgradeRequired, got {:?}", other),
            }
            let text = err.to_string().to_lowercase();
            assert!(!text.contains("401"));
            assert!(!text.contains("unauthorized"));
        }
    }

    #[tokio::test]
    async fn vault_level2_not_admitted_conflict_stays_an_api_error() {
        let app = Router::new().route(
            "/core/v1/billing/plan",
            get(|| async {
                (
                    StatusCode::CONFLICT,
                    Json(serde_json::json!({
                        "error": "not admitted",
                        "code": "VAULT_LEVEL2_NOT_ADMITTED"
                    })),
                )
                    .into_response()
            }),
        );
        let base = spawn(app).await;
        let client = ApiClient::new_with_base_url(&base);
        let err = client.get_plan_info("tok").await.unwrap_err();
        assert!(matches!(err, BridgeError::Api(_)));
    }

    #[tokio::test]
    async fn server_error_maps_to_api_error() {
        let app = Router::new().route(
            "/bridge/v1/messages/:id",
            get(|| async { (StatusCode::INTERNAL_SERVER_ERROR, "boom").into_response() }),
        );
        let base = spawn(app).await;
        let client = ApiClient::new_with_base_url(&base);
        let err = client.fetch_mail_item("tok", "msg-1").await.unwrap_err();
        match err {
            BridgeError::Api(msg) => assert!(msg.contains("500")),
            other => panic!("expected Api error, got {:?}", other),
        }
    }

    #[tokio::test]
    async fn update_metadata_patch_body_has_expected_fields() {
        let seen: Arc<TokioMutex<Option<serde_json::Value>>> = Arc::new(TokioMutex::new(None));
        let cap = seen.clone();
        let app = Router::new().route(
            "/bridge/v1/messages/:id/metadata",
            patch(move |Json(body): Json<serde_json::Value>| {
                let cap = cap.clone();
                async move {
                    *cap.lock().await = Some(body);
                    Json(serde_json::json!({"success": true}))
                }
            }),
        );
        let base = spawn(app).await;
        let client = ApiClient::new_with_base_url(&base);
        client
            .update_metadata("tok", "msg-1", "ENC", "NON")
            .await
            .unwrap();
        let body = seen.lock().await.clone().unwrap();
        assert_eq!(body["encrypted_metadata"], "ENC");
        assert_eq!(body["metadata_nonce"], "NON");
    }

    #[tokio::test]
    async fn set_read_status_patch_body_has_is_read() {
        let seen: Arc<TokioMutex<Option<serde_json::Value>>> = Arc::new(TokioMutex::new(None));
        let cap = seen.clone();
        let app = Router::new().route(
            "/bridge/v1/messages/:id/metadata",
            patch(move |Json(body): Json<serde_json::Value>| {
                let cap = cap.clone();
                async move {
                    *cap.lock().await = Some(body);
                    Json(serde_json::json!({"success": true}))
                }
            }),
        );
        let base = spawn(app).await;
        let client = ApiClient::new_with_base_url(&base);
        client.set_read_status("tok", "msg-1", true).await.unwrap();
        let body = seen.lock().await.clone().unwrap();
        assert_eq!(body["is_read"], true);
    }

    #[tokio::test]
    async fn set_mailbox_flags_forwards_raw_flags() {
        let seen: Arc<TokioMutex<Option<serde_json::Value>>> = Arc::new(TokioMutex::new(None));
        let cap = seen.clone();
        let app = Router::new().route(
            "/bridge/v1/messages/:id/metadata",
            patch(move |Json(body): Json<serde_json::Value>| {
                let cap = cap.clone();
                async move {
                    *cap.lock().await = Some(body);
                    Json(serde_json::json!({"success": true}))
                }
            }),
        );
        let base = spawn(app).await;
        let client = ApiClient::new_with_base_url(&base);
        let flags = serde_json::json!({"is_archived": true, "is_trashed": false});
        client.set_mailbox_flags("tok", "msg-1", flags).await.unwrap();
        let body = seen.lock().await.clone().unwrap();
        assert_eq!(body["is_archived"], true);
        assert_eq!(body["is_trashed"], false);
    }

    #[test]
    fn a_domain_is_read_with_or_without_its_checks() {
        let read = |body: serde_json::Value| serde_json::from_value::<CustomDomainResponse>(body).unwrap();
        let plain = read(serde_json::json!({"id": "1", "domain_name": "example.test", "status": "active"}));
        assert_eq!(plain.mx_verified, None);
        let empty = read(serde_json::json!({
            "id": "1", "domain_name": "example.test", "status": "active",
            "txt_verified": null, "mx_verified": null, "spf_verified": null, "dkim_verified": null,
            "dmarc_configured": null, "catch_all_enabled": null, "is_shared": null, "is_purchased": null,
        }));
        assert_eq!(empty.is_shared, None);
    }

    #[test]
    fn a_domain_is_named_by_either_spelling() {
        let domain: CustomDomainResponse = serde_json::from_value(
            serde_json::json!({"id": "1", "domain_name": "xn--bcher-kva.test", "status": "active"}),
        )
        .unwrap();
        for name in ["xn--bcher-kva.test", "XN--BCHER-KVA.test", "b\u{fc}cher.test", "B\u{dc}CHER.TEST"] {
            assert!(domain.is_named(name), "{name}");
        }
        for name in ["bucher.test", "bcher-kva.test", "", "xn--\u{fc}.test"] {
            assert!(!domain.is_named(name), "{name}");
        }
    }

    #[tokio::test]
    async fn an_unauthorized_response_requests_a_token_refresh() {
        let app = Router::new().route(
            "/bridge/v1/send",
            post(|| async { (StatusCode::UNAUTHORIZED, "expired").into_response() }),
        );
        let base = spawn(app).await;
        let client = ApiClient::new_with_base_url(&base);
        use futures_util::FutureExt;
        let _ = crate::auth::session::token_refresh_requested().now_or_never();
        let err = client
            .send_mail("tok", &serde_json::json!({}))
            .await
            .unwrap_err();
        assert!(matches!(err, BridgeError::Api(ref m) if m.starts_with("401")));
        tokio::time::timeout(
            std::time::Duration::from_secs(1),
            crate::auth::session::token_refresh_requested(),
        )
        .await
        .expect("a 401 must ask the refresh task to run");
    }

    #[tokio::test]
    async fn attachment_listing_uses_the_timeout_it_is_given() {
        let app = Router::new().route(
            "/mail/v1/attachments/by-mail/:id",
            get(|| async {
                tokio::time::sleep(std::time::Duration::from_millis(300)).await;
                Json(serde_json::json!({"attachments": [], "total": 0}))
            }),
        );
        let base = spawn(app).await;
        let client = ApiClient::new_with_base_url(&base);
        let err = client
            .list_attachments_for_mail("tok", "msg-1", Some(std::time::Duration::from_millis(50)))
            .await
            .unwrap_err();
        assert!(matches!(err, BridgeError::Network(ref e) if e.is_timeout()));
        let ok = client
            .list_attachments_for_mail("tok", "msg-1", Some(ATTACHMENT_TRANSFER_TIMEOUT))
            .await
            .unwrap();
        assert!(ok.attachments.is_empty());
    }

    #[tokio::test]
    async fn send_mail_posts_body_and_returns_ok() {
        let seen: Arc<TokioMutex<Vec<serde_json::Value>>> = Arc::new(TokioMutex::new(Vec::new()));
        let cap = seen.clone();
        let app = Router::new().route(
            "/bridge/v1/send",
            post(move |Json(body): Json<serde_json::Value>| {
                let cap = cap.clone();
                async move {
                    cap.lock().await.push(body);
                    Json(serde_json::json!({"success": true}))
                }
            }),
        );
        let base = spawn(app).await;
        let client = ApiClient::new_with_base_url(&base);
        let payload = serde_json::json!({"subject": "hi", "body": "there"});
        client.send_mail("tok", &payload).await.unwrap();
        let captured = seen.lock().await.clone();
        assert_eq!(captured.len(), 1);
        assert_eq!(captured[0]["subject"], "hi");
        assert_eq!(captured[0]["body"], "there");
    }

    #[tokio::test]
    async fn send_mail_non_2xx_maps_to_api_error() {
        let app = Router::new().route(
            "/bridge/v1/send",
            post(|| async { (StatusCode::BAD_REQUEST, "bad").into_response() }),
        );
        let base = spawn(app).await;
        let client = ApiClient::new_with_base_url(&base);
        let err = client
            .send_mail("tok", &serde_json::json!({}))
            .await
            .unwrap_err();
        match err {
            BridgeError::Api(msg) => assert!(msg.contains("400")),
            other => panic!("expected Api error, got {:?}", other),
        }
    }

    #[tokio::test]
    async fn get_plan_info_parses_bridge_access() {
        let app = Router::new().route(
            "/core/v1/billing/plan",
            get(|| async {
                Json(serde_json::json!({"plan_code": "star", "has_bridge_access": true}))
            }),
        );
        let base = spawn(app).await;
        let client = ApiClient::new_with_base_url(&base);
        let info = client.get_plan_info("tok").await.unwrap();
        assert_eq!(info.plan_code, "star");
        assert!(info.has_bridge_access);
    }

    #[test]
    fn mail_item_deserializes_with_optional_fields_absent() {
        let item: MailItem = serde_json::from_value(sample_item_json("only-required")).unwrap();
        assert_eq!(item.id, "only-required");
        assert!(item.ephemeral_key.is_none());
        assert!(item.thread_token.is_none());
        assert!(item.is_spam.is_none());
    }
}

#[cfg(test)]
mod guard_tests {
    use super::*;
    use axum::http::{HeaderMap as AxumHeaderMap, StatusCode};
    use axum::response::IntoResponse;
    use axum::{routing::post, Json, Router};
    use std::sync::Arc;
    use tokio::sync::Mutex as TokioMutex;

    const REQUEST_ID: &str = "00112233-4455-6677-8899-aabbccddeeff";
    const DEVICE_ID: &str = "8d4f2b1e-3c6a-4e5f-9a7b-1c2d3e4f5a6b";
    const CHANGE_ID: &str = "11111111-2222-4333-8444-555555555555";

    async fn spawn(app: Router) -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        format!("http://127.0.0.1:{}", port)
    }

    fn sample_login() -> DeviceLoginRequest {
        DeviceLoginRequest {
            challenge_id: Uuid::parse_str(DEVICE_ID).unwrap(),
            signature: String::new(),
        }
    }

    #[tokio::test]
    async fn login_and_refresh_advertise_client_level_and_explain_an_update() {
        async fn require_update(headers: AxumHeaderMap) -> impl IntoResponse {
            assert_eq!(headers["x-aster-client-level"], "1");
            assert_eq!(headers["x-aster-vault-level"], "2");
            (
                StatusCode::UPGRADE_REQUIRED,
                Json(serde_json::json!({"code": "CLIENT_UPGRADE_REQUIRED"})),
            )
        }
        let app = Router::new()
            .route("/core/v1/auth/device/code", post(require_update))
            .route("/core/v1/auth/device/code/status", axum::routing::get(require_update))
            .route("/core/v1/auth/device/challenge", post(require_update))
            .route("/core/v1/auth/device/login", post(require_update))
            .route("/core/v1/auth/refresh", post(require_update));
        let client = ApiClient::new_with_base_url(&spawn(app).await);
        let refresh = RefreshSessionRequest {
            refresh_token: String::new(),
            expected_user_id: DEVICE_ID.to_string(),
        };
        let code = DeviceCodeRequest {
            ed25519_pk: String::new(),
            mlkem_pk: String::new(),
            x25519_pk: String::new(),
            machine_name: String::new(),
            device_type: String::new(),
            envelope_versions: vec![],
        };
        for error in [
            client.generate_device_code(&code).await.unwrap_err(),
            client.poll_device_code_status("code").await.unwrap_err(),
            client.device_challenge(Uuid::nil()).await.unwrap_err(),
            client.device_login(&sample_login()).await.unwrap_err(),
            client.refresh_session(&refresh).await.unwrap_err(),
        ] {
            assert!(matches!(error, BridgeError::ClientUpgradeRequired(ref text)
                if text.contains("newer version") && text.contains("try again")));
        }
    }

    #[test]
    fn guard_required_maps_to_its_own_variant_without_the_token() {
        let body = serde_json::json!({
            "error": crate::guard::error::REQUIRED_TEXT,
            "code": "GUARD_REQUIRED",
            "details": {"request_id": REQUEST_ID, "guard_token": "gt-hidden-value", "expires_at": "2026-11-15T10:00:00Z", "methods": ["number"]},
            "request_id": REQUEST_ID,
            "guard_token": "gt-hidden-value",
        })
        .to_string();
        let err = map_error_body(reqwest::StatusCode::FORBIDDEN, &body);
        match &err {
            BridgeError::GuardRequired(msg) => assert_eq!(msg, crate::guard::error::REQUIRED_TEXT),
            other => panic!("expected GuardRequired, got {:?}", other),
        }
        assert!(!err.to_string().contains("gt-hidden-value"));
        assert!(!format!("{:?}", err).contains("gt-hidden-value"));
        assert!(!crate::runtime::is_definitive_device_failure(&err));
    }

    #[test]
    fn guard_device_pending_carries_the_hold() {
        let body = serde_json::json!({
            "error": "This device is waiting for activation.",
            "code": "GUARD_DEVICE_PENDING",
            "details": {"device_id": DEVICE_ID, "activates_at": "2026-11-15T11:00:00Z", "change_id": CHANGE_ID},
        })
        .to_string();
        match map_error_body(reqwest::StatusCode::FORBIDDEN, &body) {
            BridgeError::GuardPending { device_id, activates_at, change_id } => {
                assert_eq!(device_id.to_string(), DEVICE_ID);
                assert_eq!(activates_at.to_rfc3339(), "2026-11-15T11:00:00+00:00");
                assert_eq!(change_id.map(|id| id.to_string()).as_deref(), Some(CHANGE_ID));
            }
            other => panic!("expected GuardPending, got {:?}", other),
        }
    }

    #[test]
    fn guard_held_stays_an_api_error_with_its_text() {
        for status in [reqwest::StatusCode::CONFLICT, reqwest::StatusCode::ACCEPTED] {
            let body = serde_json::json!({
                "error": "This change is on hold.",
                "code": "GUARD_HELD",
                "details": {"id": CHANGE_ID, "kind": "device_add", "apply_after": "2026-11-15T11:00:00Z"},
            })
            .to_string();
            match map_error_body(status, &body) {
                BridgeError::Api(msg) => {
                    assert!(msg.contains("This change is on hold."));
                    assert!(!msg.contains(CHANGE_ID));
                }
                other => panic!("expected Api, got {:?}", other),
            }
        }
    }

    #[test]
    fn unknown_and_malformed_guard_bodies_fall_back_to_api() {
        let unknown = r#"{"error":"forbidden","code":"SOMETHING_ELSE"}"#;
        assert!(matches!(
            map_error_body(reqwest::StatusCode::FORBIDDEN, unknown),
            BridgeError::Api(msg) if msg.starts_with("403")
        ));
        for body in [
            r#"{"code":"GUARD_DEVICE_PENDING","details":{"device_id":"nope"}}"#,
            r#"{"code":"GUARD_REQUIRED","details":"oops"}"#,
            "not json",
        ] {
            assert!(matches!(
                map_error_body(reqwest::StatusCode::FORBIDDEN, body),
                BridgeError::Api(msg) if msg.starts_with("403")
            ));
        }
    }

    #[test]
    fn guard_throttle_records_the_wait_and_stays_transient() {
        let body = r#"{"error":"Too many approval requests.","code":"GUARD_TOO_MANY_REQUESTS","details":{"retry_after_secs":300}}"#;
        let err = map_error_parts(reqwest::StatusCode::TOO_MANY_REQUESTS, body, Some(5));
        match &err {
            BridgeError::Api(msg) => assert!(msg.starts_with("429")),
            other => panic!("expected Api, got {:?}", other),
        }
        assert!(crate::guard::error::retry_wait().unwrap().as_secs() >= 290);
    }

    #[tokio::test]
    async fn requests_carry_the_guard_header_and_read_retry_after() {
        let seen: Arc<TokioMutex<Option<String>>> = Arc::new(TokioMutex::new(None));
        let seen_in = seen.clone();
        let app = Router::new().route(
            "/core/v1/auth/device/login",
            post(move |headers: AxumHeaderMap| {
                let seen_in = seen_in.clone();
                async move {
                    *seen_in.lock().await = headers
                        .get("x-aster-guard")
                        .and_then(|v| v.to_str().ok())
                        .map(str::to_string);
                    (
                        StatusCode::TOO_MANY_REQUESTS,
                        [("retry-after", "600")],
                        Json(serde_json::json!({"error": "Paused.", "code": "GUARD_PAUSED"})),
                    )
                        .into_response()
                }
            }),
        );
        let base = spawn(app).await;
        let client = ApiClient::new_with_base_url(&base);
        let err = client.device_login(&sample_login()).await.unwrap_err();
        assert!(matches!(err, BridgeError::Api(ref msg) if msg.starts_with("429")));
        assert_eq!(seen.lock().await.as_deref(), Some("1"));
        assert!(crate::guard::error::retry_wait().unwrap().as_secs() >= 590);
    }

    #[test]
    fn device_code_status_reads_an_optional_activation_time() {
        let with_time: DeviceCodeStatusResponse = serde_json::from_str(&format!(
            r#"{{"status":"activation_pending","device_id":"{}","sealed_envelope":null,"code_secret_sealed":null,"activates_at":"2026-11-15T11:00:00Z"}}"#,
            DEVICE_ID
        ))
        .unwrap();
        assert_eq!(with_time.status, "activation_pending");
        assert_eq!(with_time.sealed_envelope, None);
        assert_eq!(
            with_time.activates_at.map(|t| t.to_rfc3339()).as_deref(),
            Some("2026-11-15T11:00:00+00:00")
        );
        let without: DeviceCodeStatusResponse =
            serde_json::from_str(r#"{"status":"pending"}"#).unwrap();
        assert_eq!(without.activates_at, None);
    }

    #[test]
    fn device_code_request_never_sends_an_action_key() {
        let body = serde_json::to_value(DeviceCodeRequest {
            ed25519_pk: "ed".to_string(),
            mlkem_pk: "kem".to_string(),
            x25519_pk: "x".to_string(),
            machine_name: "Desktop".to_string(),
            device_type: "bridge".to_string(),
            envelope_versions: vec![1, 2],
        })
        .unwrap();
        assert!(body.get("action_pk").is_none());
    }

    #[test]
    fn current_backend_device_code_replies_still_parse() {
        let pending: DeviceCodeStatusResponse =
            serde_json::from_str(r#"{"status":"pending","device_id":null,"sealed_envelope":null}"#).unwrap();
        assert_eq!(pending.status, "pending");
        assert!(pending.device_id.is_none() && pending.activates_at.is_none());
        let expired: DeviceCodeStatusResponse =
            serde_json::from_str(r#"{"status":"expired","device_id":null,"sealed_envelope":null}"#).unwrap();
        assert_eq!(expired.status, "expired");
        let confirmed: DeviceCodeStatusResponse = serde_json::from_str(&format!(
            r#"{{"status":"confirmed","device_id":"{}","sealed_envelope":"AAEC"}}"#,
            DEVICE_ID
        ))
        .unwrap();
        assert_eq!(confirmed.status, "confirmed");
        assert_eq!(confirmed.device_id, Some(Uuid::parse_str(DEVICE_ID).unwrap()));
        assert_eq!(confirmed.sealed_envelope.as_deref(), Some("AAEC"));
        assert!(confirmed.activates_at.is_none());
    }

    #[test]
    fn current_backend_device_login_reply_still_parses() {
        let body = serde_json::json!({
            "user_id": DEVICE_ID,
            "username": "alex",
            "email": "alex@example.com",
            "csrf_token": "csrf",
            "encrypted_vault": "dmF1bHQ=",
            "vault_nonce": "bm9uY2U=",
            "vault_kdf_iterations": 600000,
            "access_token": "access",
            "refresh_token": "refresh",
            "needs_prekey_replenishment": false,
            "login_challenge_required": null,
            "challenge_id": null,
            "is_suspended": null
        });
        let parsed: DeviceLoginResponse = serde_json::from_value(body).unwrap();
        assert_eq!(parsed.email, "alex@example.com");
        assert_eq!(parsed.vault_kdf_iterations, Some(600000));
        assert_eq!(parsed.access_token.as_deref(), Some("access"));
    }

    #[test]
    fn an_old_build_shows_the_fixed_guard_text() {
        let body = serde_json::json!({
            "error": crate::guard::error::REQUIRED_TEXT,
            "code": "GUARD_REQUIRED",
            "request_id": REQUEST_ID
        })
        .to_string();
        match legacy_error_body(reqwest::StatusCode::FORBIDDEN, &body) {
            BridgeError::Api(msg) => {
                assert!(msg.starts_with("403"));
                assert!(msg.contains(crate::guard::error::REQUIRED_TEXT));
            }
            other => panic!("expected Api, got {:?}", other),
        }
    }

    #[tokio::test]
    async fn status_polls_carry_the_guard_header() {
        let seen: Arc<TokioMutex<Option<String>>> = Arc::new(TokioMutex::new(None));
        let seen_in = seen.clone();
        let app = Router::new().route(
            "/core/v1/auth/device/code/status",
            axum::routing::get(move |headers: AxumHeaderMap| {
                let seen_in = seen_in.clone();
                async move {
                    *seen_in.lock().await = headers
                        .get("x-aster-guard")
                        .and_then(|v| v.to_str().ok())
                        .map(str::to_string);
                    Json(serde_json::json!({"status": "pending", "device_id": null, "sealed_envelope": null}))
                        .into_response()
                }
            }),
        );
        let base = spawn(app).await;
        let client = ApiClient::new_with_base_url(&base);
        let reply = client.poll_device_code_status("K7QM4XRT").await.unwrap();
        assert_eq!(reply.status, "pending");
        assert_eq!(seen.lock().await.as_deref(), Some("1"));
    }
}
