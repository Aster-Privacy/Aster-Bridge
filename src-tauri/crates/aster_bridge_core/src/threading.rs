//
// Aster Communications Inc.
//
// Copyright (c) 2026 Aster Communications Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later
//
use serde_json::Value;

use crate::smtp::reply_thread::message_ids;

pub const MAX_THREAD_KEYS: usize = 40;
const MAX_REFERENCE_KEYS: usize = 32;
const MAX_IN_REPLY_TO_KEYS: usize = 4;
const HEADER_HEAD_BYTES: usize = 1024;
const HEADER_TAIL_BYTES: usize = 8 * 1024;
const MAX_SUBJECT_CHARS: usize = 1024;
const MAX_SERVER_THREAD_BYTES: usize = 512;
pub const SERVER_THREAD_META_KEY: &str = "server_thread";
const REPLY_PREFIXES: &[&str] = &["re", "fwd", "fw", "aw", "wg", "sv", "vs", "antw", "rif", "tr", "enc", "odp"];

fn floor_boundary(value: &str, index: usize) -> usize {
    let mut index = index.min(value.len());
    while index > 0 && !value.is_char_boundary(index) {
        index -= 1;
    }
    index
}

fn ceil_boundary(value: &str, mut index: usize) -> usize {
    while index < value.len() && !value.is_char_boundary(index) {
        index += 1;
    }
    index
}

fn bounded_ids(value: &str, limit: usize) -> Vec<String> {
    if limit == 0 {
        return Vec::new();
    }
    if value.len() <= HEADER_HEAD_BYTES + HEADER_TAIL_BYTES {
        let ids = message_ids(value);
        return keep_root_and_tail(ids, limit);
    }
    let head = &value[..floor_boundary(value, HEADER_HEAD_BYTES)];
    let head = match head.char_indices().rev().find(|(_, c)| c.is_whitespace() || *c == '>') {
        Some((end, c)) => &head[..end + c.len_utf8()],
        None => "",
    };
    let tail = &value[ceil_boundary(value, value.len() - HEADER_TAIL_BYTES)..];
    let tail = match tail.find(|c: char| c.is_whitespace() || c == '<') {
        Some(start) => &tail[start..],
        None => "",
    };
    let mut ids: Vec<String> = message_ids(head).into_iter().take(1).collect();
    for id in message_ids(tail) {
        if !ids.contains(&id) {
            ids.push(id);
        }
    }
    keep_root_and_tail(ids, limit)
}

fn keep_root_and_tail(mut ids: Vec<String>, limit: usize) -> Vec<String> {
    if ids.len() <= limit {
        return ids;
    }
    let tail = ids.split_off(ids.len() - (limit - 1));
    ids.truncate(1);
    ids.extend(tail);
    ids
}

fn thread_key(id: &str) -> String {
    id.to_ascii_lowercase()
}

pub fn thread_keys(message_id: Option<&str>, in_reply_to: Option<&str>, references: Option<&str>) -> Vec<String> {
    let mut keys: Vec<String> = Vec::new();
    let mut push = |id: String| {
        let key = thread_key(&id);
        if keys.len() < MAX_THREAD_KEYS && !keys.contains(&key) {
            keys.push(key);
        }
    };
    references.map(|v| bounded_ids(v, MAX_REFERENCE_KEYS)).unwrap_or_default().into_iter().for_each(&mut push);
    in_reply_to.map(|v| bounded_ids(v, MAX_IN_REPLY_TO_KEYS)).unwrap_or_default().into_iter().for_each(&mut push);
    message_id.map(|v| bounded_ids(v, 1)).unwrap_or_default().into_iter().for_each(&mut push);
    keys
}

fn header_field<'a>(meta: Option<&'a Value>, key: &str) -> Option<&'a str> {
    meta.and_then(|m| m.get(key)).and_then(|v| v.as_str())
}

pub fn usable_server_thread(token: &str) -> Option<&str> {
    Some(token.trim()).filter(|t| !t.is_empty() && t.len() <= MAX_SERVER_THREAD_BYTES)
}

pub fn thread_keys_from_raw_headers(raw_headers: Option<&str>, message_id_column: Option<&str>) -> Vec<String> {
    let meta: Option<Value> = raw_headers.and_then(|raw| serde_json::from_str(raw).ok());
    let field = |key| header_field(meta.as_ref(), key);
    let own = field("message_id").filter(|v| !message_ids(&v[..floor_boundary(v, HEADER_HEAD_BYTES)]).is_empty());
    let mut keys = thread_keys(own.or(message_id_column), field("in_reply_to"), field("references"));
    if let Some(token) = field(SERVER_THREAD_META_KEY).and_then(usable_server_thread) {
        keys.truncate(MAX_THREAD_KEYS - 1);
        keys.push(format!("thread {token}"));
    }
    keys
}

pub fn reply_header_ids(value: &str) -> Vec<String> {
    bounded_ids(value, MAX_REFERENCE_KEYS)
}

pub fn reply_parent_key(raw_headers: Option<&str>) -> Option<String> {
    let meta: Option<Value> = raw_headers.and_then(|raw| serde_json::from_str(raw).ok());
    let last = |key| {
        header_field(meta.as_ref(), key)
            .and_then(|v| reply_header_ids(v).pop())
            .map(|id| thread_key(&id))
    };
    last("in_reply_to").or_else(|| last("references"))
}

pub fn addresses_in(list: &str) -> Vec<String> {
    list.split(',')
        .filter_map(|part| {
            let part = part.trim();
            let inner = match (part.rfind('<'), part.rfind('>')) {
                (Some(open), Some(close)) if open < close => &part[open + 1..close],
                _ => part,
            };
            let inner = inner.trim();
            inner.contains('@').then(|| inner.to_ascii_lowercase())
        })
        .collect()
}

fn strip_reply_prefix(subject: &str) -> Option<&str> {
    for prefix in REPLY_PREFIXES {
        let Some(rest) = subject.strip_prefix(*prefix) else { continue };
        let mut rest = rest.trim_start();
        if rest.starts_with('[') {
            match rest.find(']') {
                Some(end) if !rest[1..end].contains('[') => rest = rest[end + 1..].trim_start(),
                _ => continue,
            }
        }
        if let Some(after) = rest.strip_prefix(':').or_else(|| rest.strip_prefix('\u{ff1a}')) {
            return Some(after);
        }
    }
    None
}

fn strip_leading_blob(subject: &str) -> Option<&str> {
    let inner = subject.strip_prefix('[')?;
    let end = inner.find(']')?;
    if inner[..end].contains('[') {
        return None;
    }
    let rest = inner[end + 1..].trim_start();
    if rest.is_empty() {
        None
    } else {
        Some(rest)
    }
}

const ANSWER_PREFIXES: &[&str] = &["re", "aw", "sv", "antw", "odp"];

/// True when the subject starts like an answer ("Re:", "AW:"), not a forward.
pub fn is_reply_subject(subject: &str) -> bool {
    let collapsed = subject.split_whitespace().collect::<Vec<_>>().join(" ").to_lowercase();
    let text = collapsed.trim();
    let word: String = text.chars().take_while(|c| c.is_ascii_alphabetic()).collect();
    ANSWER_PREFIXES.contains(&word.as_str()) && strip_reply_prefix(text).is_some()
}

pub fn base_subject(subject: &str) -> String {
    let bounded: String = subject.chars().take(MAX_SUBJECT_CHARS).collect();
    let mut current = bounded.split_whitespace().collect::<Vec<_>>().join(" ").to_lowercase();
    loop {
        let before = current.len();
        let mut text = current.as_str().trim();
        while let Some(rest) = text.strip_suffix("(fwd)") {
            text = rest.trim_end();
        }
        loop {
            if let Some(rest) = strip_reply_prefix(text).or_else(|| strip_leading_blob(text)) {
                text = rest.trim_start();
            } else {
                break;
            }
        }
        if let Some(inner) = text.strip_prefix("[fwd:").and_then(|rest| rest.strip_suffix(']')) {
            text = inner.trim();
        }
        let next = text.to_string();
        if next.len() >= before {
            return next;
        }
        current = next;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_list_the_root_first_then_parents_then_the_message_itself() {
        let keys = thread_keys(Some("<C@X>"), Some("<b@x>"), Some("<a@x> <b@x>"));
        assert_eq!(keys, ["a@x", "b@x", "c@x"]);
    }

    #[test]
    fn keys_ignore_brackets_case_and_whitespace() {
        let bracketed = thread_keys(Some(" <Root@Example.TEST> "), None, None);
        let bare = thread_keys(Some("root@example.test"), None, None);
        let folded = thread_keys(None, None, Some("\r\n\t<ROOT@example.test>\r\n"));
        assert_eq!(bracketed, ["root@example.test"]);
        assert_eq!(bracketed, bare);
        assert_eq!(bracketed, folded);
    }

    #[test]
    fn no_usable_header_means_no_keys() {
        assert!(thread_keys(None, None, None).is_empty());
        assert!(thread_keys(Some("not an id"), Some(""), Some("  ")).is_empty());
    }

    #[test]
    fn huge_references_keep_the_root_and_the_newest_ids_only() {
        let refs: Vec<String> = (0..50_000).map(|n| format!("<m{}@x.test>", n)).collect();
        let keys = thread_keys(Some("<own@x.test>"), None, Some(&refs.join(" ")));
        assert!(keys.len() <= MAX_THREAD_KEYS);
        assert_eq!(keys[0], "m0@x.test");
        assert!(keys.contains(&"m49999@x.test".to_string()));
        assert!(keys.contains(&"own@x.test".to_string()));
        assert!(!keys.iter().any(|k| k.contains("m4999@") || k == "9999@x.test"));
    }

    #[test]
    fn huge_bare_references_never_yield_a_cut_id() {
        let refs: Vec<String> = (0..20_000).map(|n| format!("m{}@x.test", n)).collect();
        let keys = thread_keys(None, None, Some(&refs.join(" ")));
        assert_eq!(keys[0], "m0@x.test");
        for key in &keys {
            assert!(key.starts_with('m') && key.ends_with("@x.test"), "{}", key);
        }
    }

    #[test]
    fn multibyte_headers_at_the_cut_do_not_panic() {
        let refs = format!("<a@x>\u{3000}{}\u{3000}<z@x>", "\u{00e9}".repeat(20_000));
        let keys = thread_keys(None, Some(&"\u{4e2d}".repeat(9000)), Some(&refs));
        assert_eq!(keys, ["a@x", "z@x"]);
    }

    #[test]
    fn raw_headers_fall_back_to_the_stored_message_id() {
        let blob = r#"{"in_reply_to":"<a@x>","references":"<a@x>"}"#;
        assert_eq!(thread_keys_from_raw_headers(Some(blob), Some("C@x")), ["a@x", "c@x"]);
        assert_eq!(thread_keys_from_raw_headers(Some(r#"{"message_id":null}"#), Some("c@x")), ["c@x"]);
        assert_eq!(thread_keys_from_raw_headers(Some(r#"{"message_id":"junk"}"#), Some("<c@x>")), ["c@x"]);
        assert!(thread_keys_from_raw_headers(Some("not json"), None).is_empty());
        assert!(thread_keys_from_raw_headers(None, None).is_empty());
    }

    #[test]
    fn only_answers_count_as_replies_not_forwards() {
        assert!(is_reply_subject("Re: Add x"));
        assert!(is_reply_subject("  RE:  Add x"));
        assert!(is_reply_subject("Re[2]: Add x"));
        assert!(is_reply_subject("AW: Add x"));
        assert!(!is_reply_subject("Add x"));
        assert!(!is_reply_subject("Fwd: Add x"));
        assert!(!is_reply_subject("Fw: Add x"));
        assert!(!is_reply_subject("Real news: Add x"));
        assert!(!is_reply_subject("Re Add x"));
    }

    #[test]
    fn base_subject_strips_reply_and_forward_markers_and_tags() {
        assert_eq!(base_subject("Add x"), "add x");
        assert_eq!(base_subject("Re: Add x"), "add x");
        assert_eq!(base_subject("RE: re:Fwd:  Add   x"), "add x");
        assert_eq!(base_subject("Re[2]: Add x"), "add x");
        assert_eq!(base_subject("[Org/repo] Re: [Org/repo] Add x"), "add x");
        assert_eq!(base_subject("Re: [Org/repo] Add x (fwd)"), "add x");
        assert_eq!(base_subject("[Fwd: Add x]"), "add x");
        assert_eq!(base_subject("AW: SV: Add x"), "add x");
        assert_eq!(base_subject("[tag]"), "[tag]");
        assert_eq!(base_subject("Rex: Add x"), "rex: add x");
        assert_eq!(base_subject(""), "");
    }

    #[test]
    fn base_subject_is_bounded_on_hostile_input() {
        let nested = "Re: [a] ".repeat(100_000);
        assert_eq!(base_subject(&format!("{}topic", nested)), base_subject(&"Re: [a] ".repeat(128)));
        let brackets = "[".repeat(100_000);
        assert_eq!(base_subject(&brackets), "[".repeat(MAX_SUBJECT_CHARS));
    }

    #[test]
    fn reply_parent_key_is_the_last_in_reply_to_id_or_else_the_last_reference() {
        let both = r#"{"in_reply_to":"<Old@x> <Parent@X>","references":"<root@x> <other@x>"}"#;
        assert_eq!(reply_parent_key(Some(both)).as_deref(), Some("parent@x"));
        assert_eq!(reply_parent_key(Some(r#"{"references":"<root@x> <Last@x>"}"#)).as_deref(), Some("last@x"));
        assert_eq!(reply_parent_key(Some(r#"{"in_reply_to":"junk","references":"<r@x>"}"#)).as_deref(), Some("r@x"));
        assert_eq!(reply_parent_key(Some(r#"{"message_id":"<m@x>"}"#)), None);
        assert_eq!(reply_parent_key(Some("not json")), None);
        assert_eq!(reply_parent_key(None), None);
    }

    #[test]
    fn addresses_in_reads_names_angle_brackets_and_bare_addresses() {
        assert_eq!(
            addresses_in("Bob B <Bob@Example.Test>, carol@x.test ,  \"Doe, J\" <j@y.test>, not an address"),
            ["bob@example.test", "carol@x.test", "j@y.test"]
        );
        assert!(addresses_in("").is_empty());
    }
}
