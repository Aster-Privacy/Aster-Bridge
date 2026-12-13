//
// Aster Communications Inc.
//
// Copyright (c) 2026 Aster Communications Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later
//
//! Conversation ids for received mail.
//!
//! A message's thread id is a pure function of its own `Message-ID`,
//! `In-Reply-To` and `References` headers: the first id in `References`,
//! else the first in `In-Reply-To`, else its own `Message-ID`, hashed.
//! Every member of a chain that carries `References` therefore lands on the
//! same id whichever order the messages arrive in, and the id never depends
//! on what else is cached, so it cannot change once assigned.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::smtp::reply_thread::message_ids;

const THREAD_ID_PREFIX: &str = "astermail-jmap-thread:";
const THREAD_ID_BYTES: usize = 16;

/// The id shared by every message in the chain, or `None` when the message
/// carries no usable header (it then stays a thread of its own).
pub fn thread_id_for(
    message_id: Option<&str>,
    in_reply_to: Option<&str>,
    references: Option<&str>,
) -> Option<String> {
    let first = |value: Option<&str>| value.and_then(|v| message_ids(v).into_iter().next());
    let root = first(references)
        .or_else(|| first(in_reply_to))
        .or_else(|| first(message_id))?;
    Some(hash_root(&root))
}

/// Derives the id from the cached header blob (`raw_headers`), falling back
/// to the separately stored bare `Message-ID` when the blob lacks one.
pub fn thread_id_from_raw_headers(raw_headers: Option<&str>, message_id_column: Option<&str>) -> Option<String> {
    let meta: Option<Value> = raw_headers.and_then(|raw| serde_json::from_str(raw).ok());
    let field = |key: &str| meta.as_ref().and_then(|m| m.get(key)).and_then(|v| v.as_str());
    thread_id_for(
        field("message_id").or(message_id_column),
        field("in_reply_to"),
        field("references"),
    )
}

fn hash_root(root: &str) -> String {
    let digest = Sha256::digest(format!("{}{}", THREAD_ID_PREFIX, root).as_bytes());
    URL_SAFE_NO_PAD.encode(&digest[..THREAD_ID_BYTES])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn references_beat_in_reply_to_beat_own_id() {
        let by_refs = thread_id_for(Some("<c@x>"), Some("<b@x>"), Some("<a@x> <b@x>")).unwrap();
        assert_eq!(by_refs, thread_id_for(Some("<a@x>"), None, None).unwrap());
        let by_reply = thread_id_for(Some("<c@x>"), Some("<b@x>"), None).unwrap();
        assert_eq!(by_reply, thread_id_for(Some("<b@x>"), None, None).unwrap());
        assert_ne!(by_refs, by_reply);
    }

    #[test]
    fn a_reply_and_its_original_share_an_id_in_either_order() {
        let original = thread_id_for(Some("<pr-1@github.com>"), None, None);
        let reply = thread_id_for(
            Some("<pr-1/c2@github.com>"),
            Some("<pr-1@github.com>"),
            Some("<pr-1@github.com>"),
        );
        assert!(original.is_some());
        assert_eq!(original, reply);
    }

    #[test]
    fn no_usable_header_means_no_thread_id() {
        assert_eq!(thread_id_for(None, None, None), None);
        assert_eq!(thread_id_for(Some("not an id"), Some(""), Some("  ")), None);
    }

    #[test]
    fn ids_are_valid_jmap_ids() {
        let id = thread_id_for(Some("<a@x>"), None, None).unwrap();
        assert!(!id.is_empty() && id.len() <= 255);
        assert!(id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'));
    }

    #[test]
    fn raw_headers_fall_back_to_the_stored_message_id() {
        let blob = r#"{"in_reply_to":"<a@x>","references":"<a@x>"}"#;
        assert_eq!(
            thread_id_from_raw_headers(Some(blob), Some("c@x")),
            thread_id_for(Some("<a@x>"), None, None),
        );
        assert_eq!(
            thread_id_from_raw_headers(Some("{}"), Some("c@x")),
            thread_id_for(Some("<c@x>"), None, None),
        );
        assert_eq!(thread_id_from_raw_headers(Some("not json"), None), None);
        assert_eq!(thread_id_from_raw_headers(None, None), None);
    }
}
