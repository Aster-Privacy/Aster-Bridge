//
// Aster Communications Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later
//
use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use serde_json::Value;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use hkdf::Hkdf;
use sha2::Sha256;

const KEY_COMMITMENT_LABEL: &[u8] = b"aster-ratchet-key-commit-v1";
const KEY_COMMITMENT_LEN: usize = 32;
const ENCODED_COMMITMENT_MAX_LEN: usize = 48;

pub const KEY_COMMITMENT_REQUIRED_FROM_US: i64 = 1_799_971_200_000_000;
pub const KEY_COMMITMENT_REQUIRED_FOR_ALL_FROM_US: i64 = 1_807_747_200_000_000;
pub const REQUIRE_KEY_COMMITMENT: bool = false;

#[cfg(test)]
thread_local! {
    static THREAD_REQUIRED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

#[cfg(test)]
pub(crate) fn require_key_commitment_for_tests(value: bool) {
    THREAD_REQUIRED.with(|cell| cell.set(value));
}

pub fn is_key_commitment_required() -> bool {
    #[cfg(test)]
    return REQUIRE_KEY_COMMITMENT || THREAD_REQUIRED.with(|cell| cell.get());
    #[cfg(not(test))]
    REQUIRE_KEY_COMMITMENT
}

pub fn is_missing_when_required(commitment: Option<&Value>) -> bool {
    is_key_commitment_required() && matches!(commitment, None | Some(Value::Null))
}

pub fn is_dated_from_requirement(first_published_at_us: Option<i64>) -> bool {
    first_published_at_us.is_some_and(|first| first >= KEY_COMMITMENT_REQUIRED_FROM_US)
}

pub fn is_received_from_full_requirement(received_at_us: Option<i64>) -> bool {
    received_at_us.is_some_and(|received| received >= KEY_COMMITMENT_REQUIRED_FOR_ALL_FROM_US)
}

pub fn derive_key_commitment(message_key: &[u8]) -> Result<Zeroizing<Vec<u8>>, String> {
    let mut okm = Zeroizing::new(vec![0u8; KEY_COMMITMENT_LEN]);
    Hkdf::<Sha256>::new(None, message_key)
        .expand(KEY_COMMITMENT_LABEL, &mut okm)
        .map_err(|e| format!("hkdf expand: {}", e))?;
    Ok(okm)
}

fn decode_key_commitment(encoded: &str) -> Option<Vec<u8>> {
    if encoded.len() > ENCODED_COMMITMENT_MAX_LEN {
        return None;
    }
    let bytes = STANDARD.decode(encoded).ok()?;
    (bytes.len() == KEY_COMMITMENT_LEN && STANDARD.encode(&bytes) == encoded).then_some(bytes)
}

pub fn key_commitment_holds(message_key: &[u8], commitment: Option<&Value>) -> bool {
    let encoded = match commitment {
        None | Some(Value::Null) => return true,
        Some(Value::String(encoded)) => encoded,
        Some(_) => return false,
    };
    let Some(claimed) = decode_key_commitment(encoded) else {
        return false;
    };
    derive_key_commitment(message_key)
        .map(|expected| bool::from(expected.as_slice().ct_eq(&claimed)))
        .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const KEY_SEVEN: [u8; 32] = [7u8; 32];
    const KEY_SEVEN_COMMITMENT: &str = "1YNAa3Cn0FMUi5u9T4m8gmB2rBSvt+jp8kU4JkBUKOc=";
    const KEY_COUNTING_COMMITMENT: &str = "yv7P84ilX9WUWG2QgI17g8spLsfa3VCivc6umQ+yFYw=";

    fn counting_key() -> [u8; 32] {
        std::array::from_fn(|index| index as u8)
    }

    #[test]
    fn matches_the_web_vectors() {
        assert_eq!(STANDARD.encode(derive_key_commitment(&KEY_SEVEN).unwrap().as_slice()), KEY_SEVEN_COMMITMENT);
        assert_eq!(STANDARD.encode(derive_key_commitment(&counting_key()).unwrap().as_slice()), KEY_COUNTING_COMMITMENT);
    }

    #[test]
    fn accepts_a_missing_commitment() {
        assert!(key_commitment_holds(&KEY_SEVEN, None));
        assert!(key_commitment_holds(&KEY_SEVEN, Some(&Value::Null)));
    }

    #[test]
    fn accepts_the_matching_commitment() {
        assert!(key_commitment_holds(&KEY_SEVEN, Some(&json!(KEY_SEVEN_COMMITMENT))));
    }

    #[test]
    fn refuses_another_key_commitment() {
        assert!(!key_commitment_holds(&KEY_SEVEN, Some(&json!(KEY_COUNTING_COMMITMENT))));
    }

    #[test]
    fn refuses_malformed_commitments() {
        let unpadded = KEY_SEVEN_COMMITMENT.trim_end_matches('=');
        let url_safe = KEY_SEVEN_COMMITMENT.replace('+', "-").replace('/', "_");
        let short = STANDARD.encode([7u8; 16]);
        let long = format!("{}AAAA", KEY_SEVEN_COMMITMENT);
        for bad in [json!(unpadded), json!(url_safe), json!(short), json!(long), json!(""), json!(5), json!([1])] {
            assert!(!key_commitment_holds(&KEY_SEVEN, Some(&bad)), "{bad}");
        }
    }

    #[test]
    fn refuses_a_non_canonical_encoding() {
        let canonical = KEY_SEVEN_COMMITMENT.to_string();
        let last = canonical.chars().nth(canonical.len() - 2).unwrap();
        let alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let index = alphabet.find(last).unwrap();
        let sibling = alphabet.chars().nth(index ^ 1).unwrap();
        let mut altered = canonical.clone();
        altered.replace_range(canonical.len() - 2..canonical.len() - 1, &sibling.to_string());
        assert!(!key_commitment_holds(&KEY_SEVEN, Some(&json!(altered))));
    }
}
