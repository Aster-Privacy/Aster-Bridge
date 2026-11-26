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
use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use rand_core::{OsRng, RngCore};
use uuid::Uuid;
use zeroize::Zeroizing;

use super::keys::{decode_forgiving, CalendarKeyring, KeyId, KEY_ID_BYTES};

pub const FORMAT_V2: u8 = 2;
pub const FORMAT_V3: u8 = 3;
pub const NONCE_BYTES: usize = 12;
pub const TAG_BYTES: usize = 16;
pub const MAX_EVENT_BLOB_BYTES: usize = 65536;
pub const MAX_CALENDAR_BLOB_BYTES: usize = 4096;
const V2_MIN_BYTES: usize = 1 + TAG_BYTES;
const V3_MIN_BYTES: usize = 1 + KEY_ID_BYTES + TAG_BYTES;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Binding {
    pub calendar_id: Uuid,
    pub event_id: Option<Uuid>,
}

impl Binding {
    pub fn calendar(calendar_id: Uuid) -> Self {
        Self {
            calendar_id,
            event_id: None,
        }
    }

    pub fn event(calendar_id: Uuid, event_id: Uuid) -> Self {
        Self {
            calendar_id,
            event_id: Some(event_id),
        }
    }

    pub fn max_blob_bytes(&self) -> usize {
        if self.event_id.is_some() {
            MAX_EVENT_BLOB_BYTES
        } else {
            MAX_CALENDAR_BLOB_BYTES
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CalendarCryptoError {
    Malformed,
    UnsupportedFormat,
    KeyMissing,
    Rejected,
    NoWriteKey,
    Downgrade,
    TooLarge,
}

impl std::fmt::Display for CalendarCryptoError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let text = match self {
            CalendarCryptoError::Malformed => "calendar blob is malformed",
            CalendarCryptoError::UnsupportedFormat => "calendar blob format is not supported",
            CalendarCryptoError::KeyMissing => "calendar key is not available",
            CalendarCryptoError::Rejected => "calendar blob rejected",
            CalendarCryptoError::NoWriteKey => "calendar write key is not loaded",
            CalendarCryptoError::Downgrade => "calendar row needs the newer format",
            CalendarCryptoError::TooLarge => "calendar blob is too large",
        };
        f.write_str(text)
    }
}

impl std::error::Error for CalendarCryptoError {}

pub struct EncryptedBlob {
    pub encrypted_blob: String,
    pub blob_nonce: String,
    pub format: u8,
}

pub struct DecryptedBlob {
    pub plaintext: Zeroizing<Vec<u8>>,
    pub format: u8,
    pub current: bool,
}

pub fn encode_binding(binding: &Binding, version: u8) -> Vec<u8> {
    let event = binding.event_id.map(|id| id.to_string()).unwrap_or_default();
    format!(
        "event_id={}\ncalendar_id={}\nversion={}",
        event, binding.calendar_id, version
    )
    .into_bytes()
}

pub fn blob_format(encrypted_blob: &str) -> Option<u8> {
    decode_forgiving(encrypted_blob)?.first().copied()
}

pub fn v3_blob_key_id(encrypted_blob: &str) -> Option<KeyId> {
    let framed = decode_forgiving(encrypted_blob)?;
    if framed.len() <= 1 + KEY_ID_BYTES || framed[0] != FORMAT_V3 {
        return None;
    }
    let mut id = [0u8; KEY_ID_BYTES];
    id.copy_from_slice(&framed[1..1 + KEY_ID_BYTES]);
    Some(id)
}

fn decode_nonce(blob_nonce: &str) -> Result<[u8; NONCE_BYTES], CalendarCryptoError> {
    let bytes = decode_forgiving(blob_nonce).ok_or(CalendarCryptoError::Malformed)?;
    <[u8; NONCE_BYTES]>::try_from(bytes.as_slice()).map_err(|_| CalendarCryptoError::Malformed)
}

fn open(
    key: &[u8; 32],
    nonce: &[u8; NONCE_BYTES],
    body: &[u8],
    aad: &[u8],
) -> Option<Zeroizing<Vec<u8>>> {
    let cipher = Aes256Gcm::new_from_slice(key).ok()?;
    cipher
        .decrypt(Nonce::from_slice(nonce), Payload { msg: body, aad })
        .ok()
        .map(Zeroizing::new)
}

fn seal(
    key: &[u8; 32],
    nonce: &[u8; NONCE_BYTES],
    plaintext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, CalendarCryptoError> {
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| CalendarCryptoError::NoWriteKey)?;
    cipher
        .encrypt(
            Nonce::from_slice(nonce),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| CalendarCryptoError::Rejected)
}

pub fn decrypt_blob(
    ring: &CalendarKeyring,
    encrypted_blob: &str,
    blob_nonce: &str,
    binding: &Binding,
) -> Result<DecryptedBlob, CalendarCryptoError> {
    let framed = decode_forgiving(encrypted_blob).ok_or(CalendarCryptoError::Malformed)?;
    if framed.len() > binding.max_blob_bytes() {
        return Err(CalendarCryptoError::TooLarge);
    }
    let nonce = decode_nonce(blob_nonce)?;
    match framed.first().copied() {
        Some(FORMAT_V3) => {
            if framed.len() < V3_MIN_BYTES {
                return Err(CalendarCryptoError::Malformed);
            }
            let mut id = [0u8; KEY_ID_BYTES];
            id.copy_from_slice(&framed[1..1 + KEY_ID_BYTES]);
            let key = ring.v3_key(&id).ok_or(CalendarCryptoError::KeyMissing)?;
            let aad = encode_binding(binding, FORMAT_V3);
            let plaintext = open(key.key_bytes(), &nonce, &framed[1 + KEY_ID_BYTES..], &aad)
                .ok_or(CalendarCryptoError::Rejected)?;
            Ok(DecryptedBlob {
                plaintext,
                format: FORMAT_V3,
                current: ring.is_write_id(&id),
            })
        }
        Some(FORMAT_V2) => {
            if framed.len() < V2_MIN_BYTES {
                return Err(CalendarCryptoError::Malformed);
            }
            if ring.v2_read_keys().is_empty() {
                return Err(CalendarCryptoError::KeyMissing);
            }
            let aad = encode_binding(binding, FORMAT_V2);
            for key in ring.v2_read_keys() {
                if let Some(plaintext) = open(key, &nonce, &framed[1..], &aad) {
                    return Ok(DecryptedBlob {
                        plaintext,
                        format: FORMAT_V2,
                        current: false,
                    });
                }
            }
            Err(CalendarCryptoError::Rejected)
        }
        None => Err(CalendarCryptoError::Malformed),
        Some(_) => Err(CalendarCryptoError::UnsupportedFormat),
    }
}

pub fn write_format(
    ring: &CalendarKeyring,
    existing_format: Option<u8>,
) -> Result<u8, CalendarCryptoError> {
    let format = if ring.has_pq() {
        if ring.v3_write_key().is_none() {
            return Err(CalendarCryptoError::NoWriteKey);
        }
        FORMAT_V3
    } else {
        if ring.v2_write_key().is_none() {
            return Err(CalendarCryptoError::NoWriteKey);
        }
        FORMAT_V2
    };
    if let Some(existing) = existing_format {
        if existing > format {
            return Err(CalendarCryptoError::Downgrade);
        }
    }
    Ok(format)
}

pub fn max_plaintext_bytes(binding: &Binding, format: u8) -> usize {
    let overhead = if format == FORMAT_V3 {
        V3_MIN_BYTES
    } else {
        V2_MIN_BYTES
    };
    binding.max_blob_bytes().saturating_sub(overhead)
}

pub fn encrypt_blob(
    ring: &CalendarKeyring,
    plaintext: &[u8],
    binding: &Binding,
    existing_format: Option<u8>,
) -> Result<EncryptedBlob, CalendarCryptoError> {
    let mut nonce = [0u8; NONCE_BYTES];
    OsRng.fill_bytes(&mut nonce);
    encrypt_blob_with_nonce(ring, plaintext, binding, existing_format, nonce)
}

pub(crate) fn encrypt_blob_with_nonce(
    ring: &CalendarKeyring,
    plaintext: &[u8],
    binding: &Binding,
    existing_format: Option<u8>,
    nonce: [u8; NONCE_BYTES],
) -> Result<EncryptedBlob, CalendarCryptoError> {
    let format = write_format(ring, existing_format)?;
    if plaintext.len() > max_plaintext_bytes(binding, format) {
        return Err(CalendarCryptoError::TooLarge);
    }
    let aad = encode_binding(binding, format);
    let framed = if format == FORMAT_V3 {
        let key = ring.v3_write_key().ok_or(CalendarCryptoError::NoWriteKey)?;
        let sealed = seal(key.key_bytes(), &nonce, plaintext, &aad)?;
        let mut framed = Vec::with_capacity(1 + KEY_ID_BYTES + sealed.len());
        framed.push(FORMAT_V3);
        framed.extend_from_slice(key.id());
        framed.extend_from_slice(&sealed);
        framed
    } else {
        let key = ring.v2_write_key().ok_or(CalendarCryptoError::NoWriteKey)?;
        let sealed = seal(key, &nonce, plaintext, &aad)?;
        let mut framed = Vec::with_capacity(1 + sealed.len());
        framed.push(FORMAT_V2);
        framed.extend_from_slice(&sealed);
        framed
    };
    Ok(EncryptedBlob {
        encrypted_blob: STANDARD.encode(&framed),
        blob_nonce: STANDARD.encode(nonce),
        format,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::calendar::keys::{calendar_pq_secret, PqSecret};
    use crate::crypto::account_key::{AccountKey, AccountKeyring};

    const CAL: &str = "6f1c2a8e-3b4d-4e5f-8a9b-0c1d2e3f4a5b";
    const EVENT: &str = "0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d";

    fn accounts(current: Option<[u8; 32]>, others: &[[u8; 32]]) -> AccountKeyring {
        let mut all: Vec<AccountKey> = current.iter().map(|c| Zeroizing::new(*c)).collect();
        all.extend(others.iter().map(|o| Zeroizing::new(*o)));
        AccountKeyring {
            current: current.map(Zeroizing::new),
            all,
        }
    }

    fn secret(fill: u8) -> PqSecret {
        calendar_pq_secret(None, Some(&STANDARD.encode([fill; 64]))).unwrap()
    }

    fn v2_ring() -> CalendarKeyring {
        CalendarKeyring::from_parts(&accounts(Some([1u8; 32]), &[[2u8; 32]]), &[])
    }

    fn v3_ring() -> CalendarKeyring {
        CalendarKeyring::from_parts(&accounts(Some([1u8; 32]), &[[2u8; 32]]), &[secret(1), secret(2)])
    }

    fn event_binding() -> Binding {
        Binding::event(CAL.parse().unwrap(), EVENT.parse().unwrap())
    }

    fn reframe(blob: &str, f: impl FnOnce(&mut Vec<u8>)) -> String {
        let mut bytes = STANDARD.decode(blob).unwrap();
        f(&mut bytes);
        STANDARD.encode(bytes)
    }

    #[test]
    fn binding_bytes_are_exact() {
        assert_eq!(
            encode_binding(&event_binding(), 3),
            format!("event_id={}\ncalendar_id={}\nversion=3", EVENT, CAL).into_bytes()
        );
        assert_eq!(
            encode_binding(&Binding::calendar(CAL.parse().unwrap()), 2),
            format!("event_id=\ncalendar_id={}\nversion=2", CAL).into_bytes()
        );
        let upper: Uuid = CAL.to_uppercase().parse().unwrap();
        assert_eq!(
            encode_binding(&Binding::calendar(upper), 2),
            encode_binding(&Binding::calendar(CAL.parse().unwrap()), 2)
        );
    }

    #[test]
    fn v2_roundtrip_reports_not_current() {
        let ring = v2_ring();
        let blob = encrypt_blob(&ring, br#"{"starts_at":"a"}"#, &event_binding(), None).unwrap();
        assert_eq!(blob.format, FORMAT_V2);
        assert_eq!(blob_format(&blob.encrypted_blob), Some(FORMAT_V2));
        let out = decrypt_blob(&ring, &blob.encrypted_blob, &blob.blob_nonce, &event_binding()).unwrap();
        assert_eq!(out.plaintext.as_slice(), br#"{"starts_at":"a"}"#);
        assert_eq!(out.format, FORMAT_V2);
        assert!(!out.current);
    }

    #[test]
    fn v2_reads_with_any_previous_account_key() {
        let old = CalendarKeyring::from_parts(&accounts(Some([2u8; 32]), &[]), &[]);
        let blob = encrypt_blob(&old, b"{}", &event_binding(), None).unwrap();
        let ring = v2_ring();
        assert!(decrypt_blob(&ring, &blob.encrypted_blob, &blob.blob_nonce, &event_binding()).is_ok());
        let stranger = CalendarKeyring::from_parts(&accounts(Some([9u8; 32]), &[]), &[]);
        assert_eq!(
            decrypt_blob(&stranger, &blob.encrypted_blob, &blob.blob_nonce, &event_binding()).err(),
            Some(CalendarCryptoError::Rejected)
        );
    }

    #[test]
    fn v3_roundtrip_reports_current() {
        let ring = v3_ring();
        let blob = encrypt_blob(&ring, b"{}", &event_binding(), None).unwrap();
        assert_eq!(blob.format, FORMAT_V3);
        assert_eq!(
            v3_blob_key_id(&blob.encrypted_blob).as_ref(),
            Some(ring.v3_write_key().unwrap().id())
        );
        let out = decrypt_blob(&ring, &blob.encrypted_blob, &blob.blob_nonce, &event_binding()).unwrap();
        assert_eq!(out.format, FORMAT_V3);
        assert!(out.current);
        assert_eq!(out.plaintext.as_slice(), b"{}");
    }

    #[test]
    fn v3_from_previous_secret_reads_but_is_not_current() {
        let old = CalendarKeyring::from_parts(&accounts(Some([2u8; 32]), &[]), &[secret(2)]);
        let blob = encrypt_blob(&old, b"{}", &event_binding(), None).unwrap();
        let out = decrypt_blob(&v3_ring(), &blob.encrypted_blob, &blob.blob_nonce, &event_binding()).unwrap();
        assert!(!out.current);
    }

    #[test]
    fn wrong_binding_is_rejected() {
        for ring in [v2_ring(), v3_ring()] {
            let blob = encrypt_blob(&ring, b"{}", &event_binding(), None).unwrap();
            let other_cal = Binding::event(Uuid::new_v4(), EVENT.parse().unwrap());
            let other_event = Binding::event(CAL.parse().unwrap(), Uuid::new_v4());
            let as_calendar = Binding::calendar(CAL.parse().unwrap());
            for wrong in [other_cal, other_event, as_calendar] {
                assert_eq!(
                    decrypt_blob(&ring, &blob.encrypted_blob, &blob.blob_nonce, &wrong).err(),
                    Some(CalendarCryptoError::Rejected)
                );
            }
        }
    }

    #[test]
    fn version_swap_is_rejected() {
        let ring = v3_ring();
        let blob = encrypt_blob(&ring, b"{}", &event_binding(), None).unwrap();
        let as_v2 = reframe(&blob.encrypted_blob, |b| {
            b.drain(1..1 + KEY_ID_BYTES);
            b[0] = FORMAT_V2;
        });
        let mixed = CalendarKeyring::from_parts(&accounts(Some([1u8; 32]), &[]), &[secret(1)]);
        assert_eq!(
            decrypt_blob(&mixed, &as_v2, &blob.blob_nonce, &event_binding()).err(),
            Some(CalendarCryptoError::Rejected)
        );
        let v2 = encrypt_blob(&v2_ring(), b"{}", &event_binding(), None).unwrap();
        let as_v3 = reframe(&v2.encrypted_blob, |b| {
            b[0] = FORMAT_V3;
        });
        assert!(decrypt_blob(&v3_ring(), &as_v3, &v2.blob_nonce, &event_binding()).is_err());
    }

    #[test]
    fn tampering_is_rejected() {
        let ring = v3_ring();
        let blob = encrypt_blob(&ring, b"{\"a\":1}", &event_binding(), None).unwrap();
        let flipped = reframe(&blob.encrypted_blob, |b| {
            let last = b.len() - 1;
            b[last] ^= 1;
        });
        assert_eq!(
            decrypt_blob(&ring, &flipped, &blob.blob_nonce, &event_binding()).err(),
            Some(CalendarCryptoError::Rejected)
        );
        let truncated = reframe(&blob.encrypted_blob, |b| {
            b.truncate(b.len() - 1);
        });
        assert_eq!(
            decrypt_blob(&ring, &truncated, &blob.blob_nonce, &event_binding()).err(),
            Some(CalendarCryptoError::Rejected)
        );
        let unknown = reframe(&blob.encrypted_blob, |b| {
            b[1] ^= 0xff;
        });
        assert_eq!(
            decrypt_blob(&ring, &unknown, &blob.blob_nonce, &event_binding()).err(),
            Some(CalendarCryptoError::KeyMissing)
        );
        let other_nonce = STANDARD.encode([0u8; 12]);
        assert_eq!(
            decrypt_blob(&ring, &blob.encrypted_blob, &other_nonce, &event_binding()).err(),
            Some(CalendarCryptoError::Rejected)
        );
    }

    #[test]
    fn malformed_inputs_are_rejected() {
        let ring = v3_ring();
        let b = event_binding();
        let nonce = STANDARD.encode([0u8; 12]);
        let cases: Vec<(String, String, CalendarCryptoError)> = vec![
            ("".into(), nonce.clone(), CalendarCryptoError::Malformed),
            ("!!!!".into(), nonce.clone(), CalendarCryptoError::Malformed),
            (STANDARD.encode([2u8; 16]), nonce.clone(), CalendarCryptoError::Malformed),
            (STANDARD.encode([3u8; 32]), nonce.clone(), CalendarCryptoError::Malformed),
            (STANDARD.encode([1u8; 40]), nonce.clone(), CalendarCryptoError::UnsupportedFormat),
            (STANDARD.encode([0u8; 40]), nonce.clone(), CalendarCryptoError::UnsupportedFormat),
            (STANDARD.encode([2u8; 40]), STANDARD.encode([0u8; 11]), CalendarCryptoError::Malformed),
            (STANDARD.encode([2u8; 40]), STANDARD.encode([0u8; 16]), CalendarCryptoError::Malformed),
            (STANDARD.encode([2u8; 40]), "@@".into(), CalendarCryptoError::Malformed),
            (
                STANDARD.encode(vec![2u8; MAX_EVENT_BLOB_BYTES + 1]),
                nonce.clone(),
                CalendarCryptoError::TooLarge,
            ),
        ];
        for (blob, nonce, expected) in cases {
            assert_eq!(decrypt_blob(&ring, &blob, &nonce, &b).err(), Some(expected));
        }
        let cal = Binding::calendar(CAL.parse().unwrap());
        assert_eq!(
            decrypt_blob(&ring, &STANDARD.encode(vec![2u8; MAX_CALENDAR_BLOB_BYTES + 1]), &nonce, &cal).err(),
            Some(CalendarCryptoError::TooLarge)
        );
    }

    #[test]
    fn no_keys_means_key_missing() {
        let blob = encrypt_blob(&v2_ring(), b"{}", &event_binding(), None).unwrap();
        let empty = CalendarKeyring::empty();
        assert_eq!(
            decrypt_blob(&empty, &blob.encrypted_blob, &blob.blob_nonce, &event_binding()).err(),
            Some(CalendarCryptoError::KeyMissing)
        );
    }

    #[test]
    fn write_rules_follow_web() {
        assert_eq!(write_format(&v2_ring(), None), Ok(FORMAT_V2));
        assert_eq!(write_format(&v2_ring(), Some(FORMAT_V2)), Ok(FORMAT_V2));
        assert_eq!(write_format(&v2_ring(), Some(FORMAT_V3)), Err(CalendarCryptoError::Downgrade));
        assert_eq!(write_format(&v3_ring(), Some(FORMAT_V2)), Ok(FORMAT_V3));
        assert_eq!(write_format(&v3_ring(), Some(FORMAT_V3)), Ok(FORMAT_V3));
        let no_current = CalendarKeyring::from_parts(&accounts(None, &[[1u8; 32]]), &[secret(1)]);
        assert_eq!(write_format(&no_current, None), Err(CalendarCryptoError::NoWriteKey));
        let no_current_v2 = CalendarKeyring::from_parts(&accounts(None, &[[1u8; 32]]), &[]);
        assert_eq!(write_format(&no_current_v2, None), Err(CalendarCryptoError::NoWriteKey));
        assert_eq!(
            encrypt_blob(&CalendarKeyring::empty(), b"{}", &event_binding(), None).err(),
            Some(CalendarCryptoError::NoWriteKey)
        );
        assert_eq!(
            encrypt_blob(&v2_ring(), b"{}", &event_binding(), Some(FORMAT_V3)).err(),
            Some(CalendarCryptoError::Downgrade)
        );
    }

    #[test]
    fn size_limits_match_backend() {
        let ring = v3_ring();
        let b = event_binding();
        let max = max_plaintext_bytes(&b, FORMAT_V3);
        assert_eq!(max, MAX_EVENT_BLOB_BYTES - 33);
        let blob = encrypt_blob(&ring, &vec![b'a'; max], &b, None).unwrap();
        assert_eq!(STANDARD.decode(&blob.encrypted_blob).unwrap().len(), MAX_EVENT_BLOB_BYTES);
        assert!(decrypt_blob(&ring, &blob.encrypted_blob, &blob.blob_nonce, &b).is_ok());
        assert_eq!(
            encrypt_blob(&ring, &vec![b'a'; max + 1], &b, None).err(),
            Some(CalendarCryptoError::TooLarge)
        );
        let cal = Binding::calendar(CAL.parse().unwrap());
        assert_eq!(max_plaintext_bytes(&cal, FORMAT_V2), MAX_CALENDAR_BLOB_BYTES - 17);
        assert_eq!(
            encrypt_blob(&v2_ring(), &vec![b'a'; MAX_CALENDAR_BLOB_BYTES], &cal, None).err(),
            Some(CalendarCryptoError::TooLarge)
        );
    }

    #[test]
    fn nonces_are_fresh() {
        let ring = v3_ring();
        let a = encrypt_blob(&ring, b"{}", &event_binding(), None).unwrap();
        let b = encrypt_blob(&ring, b"{}", &event_binding(), None).unwrap();
        assert_ne!(a.blob_nonce, b.blob_nonce);
        assert_ne!(a.encrypted_blob, b.encrypted_blob);
        assert_eq!(STANDARD.decode(&a.blob_nonce).unwrap().len(), NONCE_BYTES);
    }

    #[test]
    fn fixed_nonce_is_deterministic() {
        let ring = v3_ring();
        let a = encrypt_blob_with_nonce(&ring, b"{}", &event_binding(), None, [5u8; 12]).unwrap();
        let b = encrypt_blob_with_nonce(&ring, b"{}", &event_binding(), None, [5u8; 12]).unwrap();
        assert_eq!(a.encrypted_blob, b.encrypted_blob);
    }

    #[test]
    fn key_id_helper_needs_v3_header() {
        assert!(v3_blob_key_id(&STANDARD.encode([3u8; 17])).is_none());
        assert!(v3_blob_key_id(&STANDARD.encode([3u8; 18])).is_some());
        assert!(v3_blob_key_id(&STANDARD.encode([2u8; 40])).is_none());
        assert!(v3_blob_key_id("***").is_none());
        assert_eq!(blob_format(""), None);
    }
}
