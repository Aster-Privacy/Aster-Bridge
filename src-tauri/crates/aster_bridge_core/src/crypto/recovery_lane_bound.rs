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

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use serde_json::Value;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::crypto::lane_key::LaneKeySecret;
use crate::crypto::ratchet::{ecdh_p256, hkdf_sha256, ml_kem768_decapsulate, AmbiguousOpening};
use crate::crypto::ratchet_recovery::{aes_gcm_open, LaneCandidate, RECOVERY_LANE_VERSION};

pub const RECOVERY_LANE_VERSION_KEYED: u64 = 2;
const SENDER_LABEL: &str = "aster.ratchet.recovery.lane.sender.v1";
const KEYED_LABEL: &str = "aster.ratchet.recovery.lane.v2";
const MAX_SAFE_INTEGER: u64 = (1 << 53) - 1;

fn text<'a>(value: &'a Value, key: &str) -> Option<&'a str> {
    value.get(key).and_then(Value::as_str).filter(|s| !s.is_empty())
}

fn bytes(value: &Value, key: &str) -> Option<Vec<u8>> {
    STANDARD.decode(text(value, key)?).ok()
}

fn transcript(recipient: &Value) -> Option<[String; 5]> {
    let header = recipient.get("header")?;
    let counter = |key| header.get(key).and_then(Value::as_u64).filter(|n| *n <= u64::from(u32::MAX));
    let sent_at = recipient
        .get("recovery")?
        .get("t")
        .and_then(Value::as_u64)
        .filter(|t| (1..=MAX_SAFE_INTEGER).contains(t))?;
    Some([
        text(header, "dh_public")?.to_string(),
        counter("previous_chain_length")?.to_string(),
        counter("message_number")?.to_string(),
        text(recipient, "nonce")?.to_string(),
        sent_at.to_string(),
    ])
}

fn framed_digest(parts: &[&str]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    for part in parts {
        hasher.update((part.len() as u32).to_be_bytes());
        hasher.update(part.as_bytes());
    }
    hasher.finalize().into()
}

fn open_sender_sealed(lane: &Value, label: &str, secrets: &[&[u8]], info: &[u8]) -> Option<Zeroizing<String>> {
    let mut ikm = Zeroizing::new(Vec::new());
    for secret in secrets {
        ikm.extend_from_slice(secret);
    }
    let salt = Sha256::digest(label.as_bytes());
    let key = Zeroizing::new(hkdf_sha256(&ikm, &salt, info, 32).ok()?);
    let plaintext = aes_gcm_open(&key, &bytes(lane, "snonce")?, &bytes(lane, "sct")?, info)?;
    String::from_utf8(plaintext.to_vec()).ok().map(Zeroizing::new)
}

fn open_sender_proof_with(
    lane: &Value,
    conversation_id: &str,
    sender_identity_public: &str,
    candidate: &LaneCandidate,
    transcript: Option<&[String; 5]>,
) -> Option<Zeroizing<String>> {
    if lane.get("v").and_then(Value::as_u64) != Some(RECOVERY_LANE_VERSION) {
        return None;
    }
    let kem_ct = text(lane, "kem_ct");
    let ephemeral = Zeroizing::new(ecdh_p256(&candidate.identity_secret_d, &bytes(lane, "epk")?).ok()?);
    let sender = STANDARD.decode(sender_identity_public).ok()?;
    let identity = Zeroizing::new(ecdh_p256(&candidate.identity_secret_d, &sender).ok()?);
    let pq = match kem_ct {
        Some(_) => {
            let decap = candidate.pq_decap_key.as_ref()?;
            Some(Zeroizing::new(ml_kem768_decapsulate(&bytes(lane, "kem_ct")?, decap).ok()?))
        }
        None => None,
    };
    let mut parts = vec![
        SENDER_LABEL,
        conversation_id,
        sender_identity_public,
        &candidate.identity_public,
        if kem_ct.is_some() { &candidate.pq_identity_public } else { "" },
        text(lane, "epk")?,
        kem_ct.unwrap_or(""),
    ];
    if let Some(transcript) = transcript {
        parts.extend(transcript.iter().map(String::as_str));
    }
    let info = framed_digest(&parts);
    let mut secrets: Vec<&[u8]> = vec![ephemeral.as_slice(), identity.as_slice()];
    if let Some(pq) = &pq {
        secrets.push(pq.as_slice());
    }
    open_sender_sealed(lane, SENDER_LABEL, &secrets, &info)
}

pub fn open_sender_proof(
    recipient: &Value,
    conversation_id: &str,
    sender_identity_public: &str,
    candidate: &LaneCandidate,
) -> Result<Option<Zeroizing<String>>, AmbiguousOpening> {
    let Some(lane) = recipient.get("recovery") else {
        return Ok(None);
    };
    let transcript = transcript(recipient);
    crate::crypto::ratchet::single_opening(
        [transcript.as_ref().map(Some), Some(None)].into_iter().flatten(),
        |transcript| {
            Ok(open_sender_proof_with(lane, conversation_id, sender_identity_public, candidate, transcript))
        },
        |first, next| first.as_str() == next.as_str(),
    )
}

pub fn has_transcript_proof(
    recipient: &Value,
    conversation_id: &str,
    sender_identity_public: &str,
    candidate: &LaneCandidate,
) -> bool {
    let (Some(lane), Some(transcript)) = (recipient.get("recovery"), transcript(recipient)) else {
        return false;
    };
    open_sender_proof_with(lane, conversation_id, sender_identity_public, candidate, Some(&transcript)).is_some()
}

pub fn is_keyed(recipient: &Value) -> bool {
    recipient.pointer("/recovery/v").and_then(Value::as_u64) == Some(RECOVERY_LANE_VERSION_KEYED)
}

pub fn keyed_target(recipient: &Value) -> Option<(&str, u32)> {
    let lane = recipient.get("recovery")?;
    let lane_key_id = lane.get("lk").and_then(Value::as_u64)?;
    Some((text(lane, "rid")?, u32::try_from(lane_key_id).ok()?))
}

pub fn open_keyed(
    recipient: &Value,
    conversation_id: &str,
    sender_identity_public: &str,
    candidate: &LaneCandidate,
    lane_key: &LaneKeySecret,
) -> Option<Zeroizing<String>> {
    let lane = recipient.get("recovery")?;
    if lane.get("v").and_then(Value::as_u64) != Some(RECOVERY_LANE_VERSION_KEYED)
        || lane.get("lk").and_then(Value::as_u64) != Some(u64::from(lane_key.lane_key_id))
        || text(lane, "rid") != Some(&lane_key.identity_public)
        || candidate.identity_public != lane_key.identity_public
    {
        return None;
    }
    let transcript = transcript(recipient)?;
    let lane_key_id = lane_key.lane_key_id.to_string();
    let mut parts = vec![
        KEYED_LABEL,
        conversation_id,
        sender_identity_public,
        &lane_key.identity_public,
        &lane_key_id,
        &lane_key.ec_public,
        &lane_key.pq_public,
        text(lane, "epk")?,
        text(lane, "kem_ct")?,
    ];
    parts.extend(transcript.iter().map(String::as_str));
    let info = framed_digest(&parts);
    let ephemeral = Zeroizing::new(ecdh_p256(&lane_key.ec_private, &bytes(lane, "epk")?).ok()?);
    let sender = STANDARD.decode(sender_identity_public).ok()?;
    let identity = Zeroizing::new(ecdh_p256(&candidate.identity_secret_d, &sender).ok()?);
    let pq = Zeroizing::new(ml_kem768_decapsulate(&bytes(lane, "kem_ct")?, &lane_key.pq_secret).ok()?);
    open_sender_sealed(
        lane,
        KEYED_LABEL,
        &[ephemeral.as_slice(), identity.as_slice(), pq.as_slice()],
        &info,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api_client::OwnLaneKey;
    use crate::crypto::inbound::decode_pq_decap_key;
    use crate::crypto::lane_key::open_lane_key;
    use crate::crypto::ratchet::jwk_d_bytes;
    use serde_json::json;

    const KEYED_VECTORS: &str = include_str!("testdata/recovery_lane_keyed_vectors.json");
    const LANE_VECTORS: &str = include_str!("testdata/recovery_lane_vectors.json");

    fn entry(lane: &Value, transcript: &Value) -> Value {
        let mut lane = lane.clone();
        lane["t"] = transcript["sent_at"].clone();
        json!({
            "header": {
                "dh_public": transcript["dh_public"],
                "previous_chain_length": transcript["previous_chain_length"],
                "message_number": transcript["message_number"],
            },
            "nonce": transcript["nonce"],
            "recovery": lane,
        })
    }

    fn string(value: &Value) -> &str {
        value.as_str().unwrap()
    }

    #[test]
    fn keyed_vector_opens_with_its_listed_lane_key() {
        let vectors: Value = serde_json::from_str(KEYED_VECTORS).unwrap();
        let (inputs, expected) = (&vectors["inputs"], &vectors["expected"]);
        let public = string(&inputs["recipient_identity_public"]);
        let secret = jwk_d_bytes(string(&inputs["recipient_identity_jwk"])).unwrap();
        let row = OwnLaneKey {
            record: string(&expected["record"]).to_string(),
            sealed_private: string(&expected["sealed_private"]).to_string(),
        };
        let lane_key = open_lane_key(public, &secret, None, &row).expect("lane key opens");
        let candidate = LaneCandidate {
            identity_secret_d: secret,
            identity_public: public.to_string(),
            pq_decap_key: None,
            pq_identity_public: String::new(),
            address_form: None,
        };
        let recipient = entry(&expected["lane"], &inputs["transcript"]);
        let conversation = string(&inputs["conversation_id"]);
        let sender = string(&inputs["sender_identity_public"]);

        let opened = open_keyed(&recipient, conversation, sender, &candidate, &lane_key);

        assert_eq!(opened.expect("opens").as_str(), string(&inputs["plaintext"]));
        assert!(open_keyed(&recipient, "another", sender, &candidate, &lane_key).is_none());
    }

    #[test]
    fn only_transcript_bound_vectors_count_as_transcript_proof() {
        let vectors: Value = serde_json::from_str(LANE_VECTORS).unwrap();
        for (group, bound) in [("sender_bound_cases", true), ("legacy_sender_bound_cases", false)] {
            for case in vectors[group].as_array().unwrap() {
                let field = |key: &str| case[key].as_str().filter(|s| !s.is_empty());
                let candidate = LaneCandidate {
                    identity_secret_d: jwk_d_bytes(field("recipient_identity_jwk").unwrap()).unwrap(),
                    identity_public: field("recipient_identity_public").unwrap().to_string(),
                    pq_decap_key: decode_pq_decap_key(
                        field("recipient_pq_identity_secret"),
                        field("recipient_pq_identity_seed"),
                    ),
                    pq_identity_public: field("recipient_pq_identity_public").unwrap_or("").to_string(),
                    address_form: None,
                };
                let recipient = match case.get("transcript") {
                    Some(transcript) => entry(&case["lane"], transcript),
                    None => json!({ "recovery": case["lane"] }),
                };

                let proven = has_transcript_proof(
                    &recipient,
                    field("conversation_id").unwrap(),
                    field("sender_identity_public").unwrap(),
                    &candidate,
                );

                assert_eq!(proven, bound, "{group}");
            }
        }
    }

    #[test]
    fn sender_proof_vectors_open() {
        let vectors: Value = serde_json::from_str(LANE_VECTORS).unwrap();
        for group in ["sender_bound_cases", "legacy_sender_bound_cases"] {
            let cases = vectors[group].as_array().unwrap();
            assert!(!cases.is_empty(), "{group}");
            for case in cases {
                let field = |key: &str| case[key].as_str().filter(|s| !s.is_empty());
                let candidate = LaneCandidate {
                    identity_secret_d: jwk_d_bytes(field("recipient_identity_jwk").unwrap()).unwrap(),
                    identity_public: field("recipient_identity_public").unwrap().to_string(),
                    pq_decap_key: decode_pq_decap_key(
                        field("recipient_pq_identity_secret"),
                        field("recipient_pq_identity_seed"),
                    ),
                    pq_identity_public: field("recipient_pq_identity_public").unwrap_or("").to_string(),
                    address_form: None,
                };
                let recipient = match case.get("transcript") {
                    Some(transcript) => entry(&case["lane"], transcript),
                    None => json!({ "recovery": case["lane"] }),
                };

                let opened = open_sender_proof(
                    &recipient,
                    field("conversation_id").unwrap(),
                    field("sender_identity_public").unwrap(),
                    &candidate,
                );

                assert_eq!(
                    opened.unwrap().expect("opens").as_str(),
                    field("plaintext").unwrap(),
                    "{group}",
                );
            }
        }
    }
}
