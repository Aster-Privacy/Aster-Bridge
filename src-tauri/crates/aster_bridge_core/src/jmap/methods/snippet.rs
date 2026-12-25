//
// Aster Communications Inc.
//
// Copyright (c) 2026 Aster Communications Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later
//
use std::sync::Arc;

use serde_json::{json, Value};

use crate::jmap::dispatcher::MethodError;
use crate::jmap::state::JmapContext;
use crate::message_render::{searchable_text, shown_body, ShownBody};

const SNIPPET_CHARS: usize = 200;

pub async fn get(ctx: &Arc<JmapContext>, args: Value) -> Result<Value, MethodError> {
    let account_id = ctx.require_account(&args).await?;
    let email_ids: Vec<String> = args
        .get("emailIds")
        .and_then(|v| v.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|v| v.as_str().map(|s| s.to_string()))
                .collect()
        })
        .unwrap_or_default();
    if email_ids.len() > super::MAX_OBJECTS_IN_GET {
        return Err(MethodError::new("requestTooLarge", "too many emailIds"));
    }
    let filter = args.get("filter").cloned().unwrap_or(Value::Null);
    let term = extract_text_filter(&filter).unwrap_or_default();

    let mut list = Vec::new();
    let mut not_found = Vec::new();

    for id in &email_ids {
        let cached = ctx.db.get_cached_message(id).ok().flatten();
        let Some(m) = cached else {
            not_found.push(id.clone());
            continue;
        };

        let meta: Value = m
            .raw_headers
            .as_deref()
            .and_then(|s| serde_json::from_str(s).ok())
            .unwrap_or(Value::Null);
        let shown = shown_body(&meta, m.body_text.as_deref());
        let indexed = if term.is_empty() {
            None
        } else {
            ctx.db.fts_snippet(id, &term).ok().flatten()
        };
        let as_stored = shown.notice.is_empty() && !shown.is_html;
        let (subject_snip, body_snip) = match indexed {
            Some((subject, body)) if as_stored => (subject, body),
            Some((subject, _)) => (subject, Some(body_snippet(&shown, &term))),
            None => (
                Some(html_escape(&truncate_chars(m.subject.as_deref().unwrap_or(""), SNIPPET_CHARS))),
                Some(body_snippet(&shown, &term)),
            ),
        };

        list.push(json!({
            "emailId": id,
            "subject": subject_snip,
            "preview": body_snip,
        }));
    }

    Ok(json!({
        "accountId": account_id,
        "list": list,
        "notFound": not_found,
    }))
}

fn one_line(text: &str) -> String {
    text.split(|c: char| c.is_whitespace() || c.is_control())
        .filter(|word| !word.is_empty())
        .collect::<Vec<_>>()
        .join(" ")
}

fn body_snippet(shown: &ShownBody<'_>, term: &str) -> String {
    let text = searchable_text(shown);
    if shown.notice.is_empty() && !shown.is_html {
        return make_substring_snippet(&text, term);
    }
    let text = one_line(&text);
    let lower = text.to_lowercase();
    let found = std::iter::once(term)
        .chain(term.split_whitespace())
        .find(|part| !part.is_empty() && lower.contains(&part.to_lowercase()))
        .unwrap_or(term);
    let snippet = make_substring_snippet(&text, found);
    if shown.notice.is_empty() {
        return snippet;
    }
    format!("{} {snippet}", html_escape(&one_line(&shown.notice)))
}

fn extract_text_filter(f: &Value) -> Option<String> {
    if let Some(t) = f.get("text").and_then(|v| v.as_str()) {
        return Some(t.to_string());
    }
    if let Some(t) = f.get("subject").and_then(|v| v.as_str()) {
        return Some(t.to_string());
    }
    if let Some(t) = f.get("body").and_then(|v| v.as_str()) {
        return Some(t.to_string());
    }
    if let Some(conds) = f.get("conditions").and_then(|v| v.as_array()) {
        for c in conds {
            if let Some(t) = extract_text_filter(c) {
                return Some(t);
            }
        }
    }
    None
}

fn truncate_chars(text: &str, max: usize) -> String {
    text.chars().take(max).collect()
}

fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

fn make_substring_snippet(text: &str, term: &str) -> String {
    if text.is_empty() {
        return String::new();
    }
    if term.is_empty() {
        return html_escape(&truncate_chars(text, SNIPPET_CHARS));
    }
    let max_chars = SNIPPET_CHARS;
    let needle = term.to_lowercase();
    let lower_full = text.to_lowercase();
    let Some(match_byte) = lower_full.find(&needle) else {
        return html_escape(&truncate_chars(text, max_chars));
    };
    let pre_chars = lower_full[..match_byte].chars().count();
    let needle_chars = needle.chars().count();
    let window_start = pre_chars.saturating_sub(40);
    let collected: Vec<char> = text.chars().skip(window_start).take(max_chars).collect();
    let local_match = pre_chars - window_start;
    if local_match + needle_chars > collected.len() {
        return html_escape(&collected.iter().collect::<String>());
    }
    let prefix: String = collected[..local_match].iter().collect();
    let middle: String = collected[local_match..local_match + needle_chars].iter().collect();
    let suffix: String = collected[local_match + needle_chars..].iter().collect();
    format!("{}<mark>{}</mark>{}", html_escape(&prefix), html_escape(&middle), html_escape(&suffix))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::session::Session;
    use crate::db::Database;
    use tokio::sync::{broadcast, RwLock};
    use uuid::Uuid;

    fn ok(r: Result<Value, MethodError>) -> Value {
        match r {
            Ok(v) => v,
            Err(e) => panic!("expected ok, got error: {} {}", e.kind, e.message),
        }
    }

    fn err_kind(r: Result<Value, MethodError>) -> String {
        match r {
            Ok(_) => panic!("expected error, got ok"),
            Err(e) => e.kind,
        }
    }

    fn test_ctx() -> (Arc<JmapContext>, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let db = Arc::new(Database::open_with_key(dir.path(), &[8u8; 32]).unwrap());
        db.seed_jmap_mailboxes().unwrap();
        let session = Arc::new(RwLock::new(Session {
            data_kek: None,
            user_id: Uuid::new_v4(),
            username: "tester".to_string(),
            email: "tester@aster.test".to_string(),
            access_token: zeroize::Zeroizing::new("stub".to_string()),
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
            ratchet_recovery: Default::default(),
            external_pgp_key: None,
        }));
        let client = Arc::new(crate::api_client::ApiClient::new());
        let (tx, _rx) = broadcast::channel(8);
        (JmapContext::new(session, db, client, tx), dir)
    }

    fn add_msg(ctx: &Arc<JmapContext>, id: &str, subject: &str, body: &str) {
        ctx.db
            .upsert_cached_message(id, "inbox", Some(subject), Some("a@b.com"), Some("c@d.com"), Some("2026-01-01T00:00:00Z"), 10, Some(body), Some("{}"))
            .unwrap();
    }

    const FLAGGED_HTML: &str = r#"{"is_html":true,"sender_unverified":true}"#;
    const FLAGGED_TEXT: &str = r#"{"is_html":false,"sender_unverified":true}"#;
    const PLAIN_HTML: &str = r#"{"is_html":true}"#;
    const MARKUP: &str = "<html><head><style>p{color:red}</style></head><body><p>Your <b>order</b> is ready &amp; packed</p></body></html>";

    async fn preview_for(meta: &str, body: &str, filter: Value) -> String {
        let (ctx, _d) = test_ctx();
        ctx.db
            .upsert_cached_message("m1", "inbox", Some("Subject"), Some("a@b.com"), Some("c@d.com"), Some("2026-01-01T00:00:00Z"), 10, Some(body), Some(meta))
            .unwrap();
        let res = ok(get(&ctx, json!({"emailIds": ["m1"], "filter": filter})).await);
        res["list"][0]["preview"].as_str().unwrap_or_default().to_string()
    }

    fn after_notice(preview: &str) -> String {
        preview
            .strip_prefix(&format!("{} ", html_escape(crate::message_render::SENDER_UNVERIFIED_NOTE)))
            .unwrap_or_else(|| panic!("the notice comes first: {preview}"))
            .to_string()
    }

    #[tokio::test]
    async fn snippet_without_a_term_shows_the_notice_and_readable_text() {
        let shown = preview_for(FLAGGED_HTML, MARKUP, Value::Null).await;
        assert_eq!(after_notice(&shown), "Your order is ready &amp; packed");
        let shown = preview_for(FLAGGED_TEXT, "plain words", Value::Null).await;
        assert_eq!(after_notice(&shown), "plain words");
        let shown = preview_for(PLAIN_HTML, MARKUP, Value::Null).await;
        assert_eq!(shown, "Your order is ready &amp; packed");
    }

    #[tokio::test]
    async fn snippet_for_an_indexed_word_shows_the_notice_and_readable_text() {
        let term = json!({"text": "ready"});
        let shown = preview_for(FLAGGED_HTML, MARKUP, term.clone()).await;
        assert_eq!(after_notice(&shown), "Your order is <mark>ready</mark> &amp; packed");
        let shown = preview_for(FLAGGED_TEXT, "all ready now", term.clone()).await;
        assert_eq!(after_notice(&shown), "all <mark>ready</mark> now");
        let shown = preview_for(PLAIN_HTML, MARKUP, term).await;
        assert_eq!(shown, "Your order is <mark>ready</mark> &amp; packed");
        let shown = preview_for(FLAGGED_HTML, MARKUP, json!({"text": "packed order"})).await;
        assert_eq!(after_notice(&shown), "Your order is ready &amp; <mark>packed</mark>");
    }

    #[tokio::test]
    async fn snippet_for_part_of_a_word_shows_the_notice_and_readable_text() {
        let term = json!({"text": "eady"});
        let shown = preview_for(FLAGGED_HTML, MARKUP, term.clone()).await;
        assert_eq!(after_notice(&shown), "Your order is r<mark>eady</mark> &amp; packed");
        let shown = preview_for(FLAGGED_TEXT, "all ready now", term.clone()).await;
        assert_eq!(after_notice(&shown), "all r<mark>eady</mark> now");
        let shown = preview_for(PLAIN_HTML, MARKUP, term).await;
        assert_eq!(shown, "Your order is r<mark>eady</mark> &amp; packed");
        let shown = preview_for(FLAGGED_HTML, MARKUP, json!({"text": "color:red"})).await;
        assert_eq!(after_notice(&shown), "Your order is ready &amp; packed");
    }

    #[tokio::test]
    async fn snippet_keeps_the_notice_when_the_match_is_far_into_the_body() {
        let body = format!("<p>{}needle here</p>", "word ".repeat(400));
        let shown = preview_for(FLAGGED_HTML, &body, json!({"text": "needle"})).await;
        assert!(after_notice(&shown).contains("<mark>needle</mark> here"), "{shown}");
    }

    #[tokio::test]
    async fn snippet_shows_every_notice_before_the_match() {
        let meta = r#"{"is_html":true,"sender_unverified":true,"not_end_to_end_encrypted":true,"attachments_unverified":true}"#;
        let shown = preview_for(meta, MARKUP, json!({"text": "ready"})).await;
        let notices = [
            crate::message_render::SENDER_UNVERIFIED_NOTE,
            crate::message_render::NOT_END_TO_END_ENCRYPTED_NOTE,
            crate::message_render::ATTACHMENTS_UNVERIFIED_NOTE,
        ];
        let expected = format!("{} Your order is <mark>ready</mark> &amp; packed", html_escape(&notices.join(" ")));
        assert_eq!(shown, expected);
    }

    #[test]
    fn html_escape_all_specials() {
        assert_eq!(html_escape("<a> & \"b\""), "&lt;a&gt; &amp; &quot;b&quot;");
    }

    #[test]
    fn truncate_chars_respects_unicode_boundaries() {
        assert_eq!(truncate_chars("héllo", 3), "hél");
        assert_eq!(truncate_chars("ab", 10), "ab");
    }

    #[test]
    fn extract_text_filter_priority_and_nested() {
        assert_eq!(extract_text_filter(&json!({"text": "x"})), Some("x".to_string()));
        assert_eq!(extract_text_filter(&json!({"subject": "y"})), Some("y".to_string()));
        let nested = json!({"conditions": [{"body": "z"}]});
        assert_eq!(extract_text_filter(&nested), Some("z".to_string()));
        assert_eq!(extract_text_filter(&json!({"from": "q"})), None);
        assert_eq!(extract_text_filter(&Value::Null), None);
    }

    #[test]
    fn make_substring_snippet_marks_match() {
        let s = make_substring_snippet("the quick brown fox", "brown");
        assert!(s.contains("<mark>brown</mark>"));
    }

    #[test]
    fn make_substring_snippet_no_match_truncates() {
        let s = make_substring_snippet("hello world", "zzz");
        assert_eq!(s, "hello world");
        assert!(!s.contains("<mark>"));
    }

    #[test]
    fn make_substring_snippet_escapes_unmatched_text() {
        let s = make_substring_snippet("<img src=x onerror='a'>", "zzz");
        assert_eq!(s, "&lt;img src=x onerror=&#39;a&#39;&gt;");
    }

    #[test]
    fn make_substring_snippet_escapes_a_match_cut_by_the_window() {
        let text = format!("<b>{}", "n".repeat(250));
        let s = make_substring_snippet(&text, &"n".repeat(199));
        assert!(!s.contains('<'), "{s}");
        assert!(s.contains("&lt;b&gt;"), "{s}");
    }

    #[test]
    fn make_substring_snippet_empty_text() {
        assert_eq!(make_substring_snippet("", "x"), "");
    }

    #[test]
    fn make_substring_snippet_escapes_html() {
        let s = make_substring_snippet("a <b> match here", "match");
        assert!(s.contains("&lt;b&gt;"));
        assert!(s.contains("<mark>match</mark>"));
    }

    #[tokio::test]
    async fn get_without_term_returns_truncated_escaped() {
        let (ctx, _d) = test_ctx();
        add_msg(&ctx, "e1", "Hello <World>", "body text");
        let res = ok(get(&ctx, json!({"emailIds": ["e1"]})).await);
        assert_eq!(res["list"][0]["emailId"], json!("e1"));
        assert_eq!(res["list"][0]["subject"], json!("Hello &lt;World&gt;"));
    }

    #[tokio::test]
    async fn get_reports_not_found() {
        let (ctx, _d) = test_ctx();
        let res = ok(get(&ctx, json!({"emailIds": ["ghost"]})).await);
        assert!(res["list"].as_array().unwrap().is_empty());
        assert_eq!(res["notFound"], json!(["ghost"]));
    }

    #[tokio::test]
    async fn get_with_term_highlights() {
        let (ctx, _d) = test_ctx();
        add_msg(&ctx, "e2", "Report", "the quarterly report is attached");
        let res = ok(get(&ctx, json!({"emailIds": ["e2"], "filter": {"text": "quarterly"}})).await);
        let preview = res["list"][0]["preview"].as_str().unwrap_or("");
        assert!(preview.contains("<mark>"));
    }

    #[tokio::test]
    async fn get_rejects_too_many_ids() {
        let (ctx, _d) = test_ctx();
        let ids: Vec<String> = (0..501).map(|i| i.to_string()).collect();
        assert_eq!(
            err_kind(get(&ctx, json!({"emailIds": ids})).await),
            "requestTooLarge"
        );
    }

    #[tokio::test]
    async fn get_empty_email_ids() {
        let (ctx, _d) = test_ctx();
        let res = ok(get(&ctx, json!({})).await);
        assert!(res["list"].as_array().unwrap().is_empty());
        assert!(res["notFound"].as_array().unwrap().is_empty());
    }
}
