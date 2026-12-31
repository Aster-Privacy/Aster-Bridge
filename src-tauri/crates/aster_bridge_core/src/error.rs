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

#[derive(Debug, thiserror::Error)]
#[allow(dead_code)]
pub enum BridgeError {
    #[error("authentication failed: {0}")]
    Auth(String),

    #[error("API error: {0}")]
    Api(String),

    #[error("crypto error: {0}")]
    Crypto(String),

    #[error("draft cannot be confirmed")]
    DraftUnconfirmed,

    #[error("database error: {0}")]
    Database(String),

    #[error("IMAP protocol error: {0}")]
    Imap(String),

    #[error("SMTP protocol error: {0}")]
    Smtp(String),

    #[error("configuration error: {0}")]
    Config(String),

    #[error("network error: {0}")]
    Network(#[from] reqwest::Error),

    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),

    #[error("plan limit exceeded: {0}")]
    PlanLimit(String),

    #[error("plan_upgrade_required: {0}")]
    PlanUpgradeRequired(String),

    #[error("client_upgrade_required: {0}")]
    ClientUpgradeRequired(String),

    #[error("message too large: {0}")]
    MessageTooLarge(String),

    #[error("recipient key not trusted: {0}")]
    RecipientKey(String),

    #[error("guard_required: {0}")]
    GuardRequired(String),

    #[error("guard_device_pending: activates at {activates_at}")]
    GuardPending {
        device_id: uuid::Uuid,
        activates_at: chrono::DateTime<chrono::Utc>,
        change_id: Option<uuid::Uuid>,
    },

    #[error("sign_in_denied: the sign-in was declined")]
    SignInDenied,

    #[error("sign_in_expired: the sign-in code expired")]
    SignInExpired,

    #[error("{0}")]
    SendingDisabled(String),

    #[error("{0}")]
    SendingLimited(String),

    #[error("{0}")]
    EncryptionRequired(String),

    #[error("{0}")]
    EncryptionSettingUnknown(String),

    #[error("{0}")]
    RecipientKeyRefused(String),

    #[error("{0}")]
    RecipientLookupUnavailable(String),

    #[error("keystore_unavailable: {0}")]
    KeystoreUnavailable(String),
}

pub const SENDING_DISABLED_TEXT: &str = "Sending from this alias is disabled. First enable it.";

pub const RECIPIENT_KEY_CHANGED_TEXT: &str = "A recipient's saved encryption key changed while the message was being prepared, so the message was not sent. Send the message again.";

pub const SENDING_DISABLED_CODE: &str = "ALIAS_SENDING_DISABLED";

pub const SENDING_LIMITED_TEXT: &str = "Sending is limited.";

pub const SENDING_LIMITED_VERIFY_TEXT: &str = "Sending is limited. Upgrade to a paid plan to verify your account.";

pub const ENCRYPTION_REQUIRED_TEXT: &str = "Require encryption is on in your Aster settings, so this message wasn't sent. To send it to an outside address, encrypt it with inline OpenPGP in your mail app or turn off Require encryption.";

pub const ENCRYPTION_SETTING_UNKNOWN_TEXT: &str = "Aster Bridge couldn't check your Require encryption setting, so this message wasn't sent. Try again in a few minutes.";

pub const ENCRYPTION_REQUIRED_PREFIX: &str = "Require encryption is on and Aster found no public key for";

pub const SENDING_LIMITED_CODE: &str = "SENDING_LIMITED";

pub const RECIPIENT_LOOKUP_UNAVAILABLE_CODE: &str = "ENCRYPTED_RECIPIENT_UNAVAILABLE";

pub const RECIPIENT_LOOKUP_UNAVAILABLE_TEXT: &str = "Aster couldn't look up a recipient's public key, so this message wasn't sent. Try again in a few minutes.";

pub const RECIPIENT_KEY_WITHDRAWN_CODE: &str = "RECIPIENT_KEY_WITHDRAWN";

pub const RECIPIENT_KEY_WITHDRAWN_TEXT: &str = "A recipient's mail provider no longer publishes a public key that works, so this message wasn't sent. Ask the recipient for a current key.";

pub const RECIPIENT_KEY_UNUSABLE_CODE: &str = "RECIPIENT_KEY_UNUSABLE";

pub const RECIPIENT_KEY_UNUSABLE_TEXT: &str = "Aster can't encrypt to a recipient's public key, so this message wasn't sent. Ask the recipient for a new key.";

pub const RECIPIENT_KEY_TOO_WEAK_CODE: &str = "RECIPIENT_KEY_TOO_WEAK";

pub const RECIPIENT_KEY_TOO_WEAK_TEXT: &str = "A recipient's public key is too old or too short to protect this message, so it wasn't sent. Ask the recipient for a newer key.";

const SERVER_REASON_MAX_BYTES: usize = 300;

pub fn recipient_key_error(code: &str, server_reason: Option<&str>) -> Option<BridgeError> {
    let (own_text, kind): (&str, fn(String) -> BridgeError) = match code {
        RECIPIENT_LOOKUP_UNAVAILABLE_CODE => {
            (RECIPIENT_LOOKUP_UNAVAILABLE_TEXT, BridgeError::RecipientLookupUnavailable)
        }
        RECIPIENT_KEY_WITHDRAWN_CODE => (RECIPIENT_KEY_WITHDRAWN_TEXT, BridgeError::RecipientKeyRefused),
        RECIPIENT_KEY_UNUSABLE_CODE => (RECIPIENT_KEY_UNUSABLE_TEXT, BridgeError::RecipientKeyRefused),
        RECIPIENT_KEY_TOO_WEAK_CODE => (RECIPIENT_KEY_TOO_WEAK_TEXT, BridgeError::RecipientKeyRefused),
        _ => return None,
    };
    let reason = crate::protocol_text::response_text(server_reason.unwrap_or_default());
    let reason = reason.trim();
    let is_shown = !reason.is_empty() && reason.len() <= SERVER_REASON_MAX_BYTES;
    Some(kind(if is_shown { reason } else { own_text }.to_string()))
}

pub type Result<T> = std::result::Result<T, BridgeError>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn display_includes_variant_label_and_message() {
        assert_eq!(
            BridgeError::Auth("bad token".to_string()).to_string(),
            "authentication failed: bad token"
        );
        assert_eq!(
            BridgeError::Crypto("nonce".to_string()).to_string(),
            "crypto error: nonce"
        );
        assert_eq!(
            BridgeError::Config("missing".to_string()).to_string(),
            "configuration error: missing"
        );
        assert_eq!(
            BridgeError::PlanUpgradeRequired("pro".to_string()).to_string(),
            "plan_upgrade_required: pro"
        );
        assert_eq!(
            BridgeError::ClientUpgradeRequired("update".to_string()).to_string(),
            "client_upgrade_required: update"
        );
        assert_eq!(
            BridgeError::KeystoreUnavailable("locked".to_string()).to_string(),
            "keystore_unavailable: locked"
        );
    }

    #[test]
    fn from_io_error_maps_to_io_variant() {
        let io = std::io::Error::new(std::io::ErrorKind::NotFound, "nope");
        let err: BridgeError = io.into();
        assert!(matches!(err, BridgeError::Io(_)));
        assert!(err.to_string().starts_with("IO error:"));
    }

    #[test]
    fn from_io_error_propagates_through_result() {
        fn fails() -> Result<()> {
            std::fs::read_to_string("/nonexistent/aster/bridge/path")?;
            Ok(())
        }
        let err = fails().unwrap_err();
        assert!(matches!(err, BridgeError::Io(_)));
    }

    #[test]
    fn debug_is_distinct_from_display() {
        let err = BridgeError::Api("rate limited".to_string());
        let debug = format!("{:?}", err);
        let display = err.to_string();
        assert!(debug.contains("Api"));
        assert_eq!(display, "API error: rate limited");
    }
}
