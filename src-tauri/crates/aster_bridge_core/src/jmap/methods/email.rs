//
// Aster Communications Inc.
//
// Copyright (c) 2026 Aster Communications Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later
//
use std::collections::HashMap;
use std::sync::Arc;

use rusqlite::OptionalExtension;
use serde_json::{json, Value};

use crate::db::{CachedAttachment, CachedMessage};
use crate::jmap::dispatcher::MethodError;
use crate::jmap::email_model::{
    derive_bodies, header_property_value, headers_value, normalize_line_ends, parse_get_args,
    parse_header_block, truncate_value, utc_date, GetOptions, HeaderList, Part, DEFAULT_PROPERTIES,
};
use crate::jmap::state::JmapContext;
use crate::jmap::store;

pub async fn get(ctx: &Arc<JmapContext>, args: Value) -> Result<Value, MethodError> {
    let account_id = ctx.require_account(&args).await?;
    let (ids, options) = parse_get_args(&args)?;
    let want: Vec<String> = match ids {
        None => ctx.db.list_all_message_ids().unwrap_or_default(),
        Some(ids) => ids,
    };
    if want.len() > super::MAX_OBJECTS_IN_GET {
        return Err(MethodError::new(
            "requestTooLarge",
            format!("ids exceeds maxObjectsInGet ({})", super::MAX_OBJECTS_IN_GET),
        ));
    }

    let label_to_id = store::label_to_mailbox_id_map(&ctx.db);
    let mut list = Vec::new();
    let mut not_found = Vec::new();

    let with_body = options.fetches_values()
        || !options.header_props().is_empty()
        || ["preview", "size", "headers", "bodyStructure", "textBody", "htmlBody", "attachments"]
            .iter()
            .any(|name| options.wants(name));
    let messages = ctx.db.get_cached_messages(&want, with_body).unwrap_or_default();
    let stored: Vec<String> = messages
        .values()
        .filter(|m| crate::db::attachment_parts_known(m.attachments_state))
        .map(|m| m.aster_id.clone())
        .collect();
    let mut attachment_meta = ctx
        .db
        .get_attachment_meta_for_messages(&stored)
        .unwrap_or_default();
    if options.fetch_all {
        for (id, parts) in attachment_meta.iter_mut() {
            load_text_attachments(ctx, id, parts);
        }
    }

    for id in &want {
        match messages.get(id) {
            Some(m) => {
                let attachments = attachment_meta.get(id).map(Vec::as_slice).unwrap_or(&[]);
                let stored_keywords = ctx.db.message_keywords(id).unwrap_or_default();
                list.push(serialize_email(m, &label_to_id, &options, attachments, &stored_keywords))
            }
            None => not_found.push(id.clone()),
        }
    }

    let state = ctx.db.jmap_state_get("Email").unwrap_or(0);
    Ok(json!({
        "accountId": account_id,
        "state": state.to_string(),
        "list": list,
        "notFound": not_found,
    }))
}

fn is_text_attachment(attachment: &CachedAttachment) -> bool {
    attachment.content_type.starts_with("text/")
}

fn load_text_attachments(ctx: &Arc<JmapContext>, id: &str, parts: &mut [CachedAttachment]) {
    if !parts.iter().any(is_text_attachment) {
        return;
    }
    let loaded = ctx.db.get_message_attachments(id).unwrap_or_default();
    for full in loaded.into_iter().filter(is_text_attachment) {
        if let Some(part) = parts.iter_mut().find(|part| part.seq == full.seq) {
            part.data = full.data;
        }
    }
}

fn attachment_text(attachment: &CachedAttachment) -> Option<(String, bool)> {
    if attachment.data.is_empty() && attachment.size > 0 {
        return None;
    }
    let text = String::from_utf8_lossy(&attachment.data).into_owned();
    Some((text, std::str::from_utf8(&attachment.data).is_err()))
}

fn attachment_part_type(declared: &str) -> String {
    if declared.trim().to_ascii_lowercase().starts_with("multipart/") {
        "application/octet-stream".to_string()
    } else {
        declared.to_string()
    }
}

fn message_id_values(stored: &str) -> Value {
    let mut ids = crate::smtp::reply_thread::message_ids(stored);
    let bare = stored.trim();
    if ids.is_empty() && !bare.is_empty() && !bare.contains(|c: char| c.is_whitespace() || c == '<' || c == '>') {
        ids.push(bare.to_string());
    }
    if ids.is_empty() {
        Value::Null
    } else {
        json!(ids)
    }
}

fn collect_parts<'a>(part: &'a Part, out: &mut Vec<&'a Part>) {
    out.push(part);
    for sub in &part.sub_parts {
        collect_parts(sub, out);
    }
}

fn serialize_email(
    m: &CachedMessage,
    label_to_id: &HashMap<String, String>,
    options: &GetOptions,
    attachments: &[CachedAttachment],
    stored_keywords: &[String],
) -> Value {
    let mailbox_id = label_to_id.get(&m.folder).cloned().unwrap_or_default();
    let mut mailbox_ids = serde_json::Map::new();
    mailbox_ids.insert(mailbox_id, json!(true));

    let mut keywords = serde_json::Map::new();
    if m.flags & 1 != 0 { keywords.insert("$seen".to_string(), json!(true)); }
    if m.flags & 2 != 0 { keywords.insert("$answered".to_string(), json!(true)); }
    if m.flags & 4 != 0 { keywords.insert("$flagged".to_string(), json!(true)); }
    if m.flags & 8 != 0 { keywords.insert("$deleted".to_string(), json!(true)); }
    if m.flags & 16 != 0 { keywords.insert("$draft".to_string(), json!(true)); }
    if m.flags & 32 != 0 { keywords.insert("$forwarded".to_string(), json!(true)); }
    for keyword in stored_keywords {
        keywords.entry(keyword.clone()).or_insert(json!(true));
    }

    let meta: Value = m
        .raw_headers
        .as_deref()
        .and_then(|s| serde_json::from_str(s).ok())
        .unwrap_or(json!({}));
    let shown = crate::message_render::shown_body(&meta, m.body_text.as_deref());
    let is_html = shown.is_html;
    let body_size = if shown.notice.is_empty() {
        m.size
    } else {
        shown.text.as_ref().map_or(m.size, |text| text.len() as i64) + shown.notice.len() as i64
    };
    let message_id = meta.get("message_id").and_then(|v| v.as_str()).map(message_id_values);
    let attachment_count = meta
        .get("attachment_count")
        .and_then(|v| v.as_u64())
        .unwrap_or(0);

    let stored_date = m.date.as_deref().and_then(utc_date);
    let received_at = stored_date
        .clone()
        .unwrap_or_else(|| chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true));

    let from = parse_from(&m.sender);
    let to = parse_address_list(&m.recipients);
    let subject = m.subject.clone().unwrap_or_default();

    let header_props = options.header_props();
    let part_headers = options.wants_part_headers();
    let top_headers = if options.wants("headers") || !header_props.is_empty() || part_headers {
        parse_header_block(&crate::jmap::mime::header_block(m, attachments))
    } else {
        Vec::new()
    };
    let rendered = (part_headers && !attachments.is_empty())
        .then(|| crate::message_render::render_layout(m, attachments));
    let headers_of = |section: &str| -> HeaderList {
        rendered
            .as_ref()
            .and_then(|r| r.part_header(section))
            .map(parse_header_block)
            .unwrap_or_default()
    };

    let referenced = crate::message_render::inline_parts(attachments, is_html, m.body_text.as_deref());
    let attachment_part = |section: String, a: &CachedAttachment| {
        let inline = referenced.contains(&a.seq);
        Part {
            headers: headers_of(&section),
            part_id: Some(section),
            blob_id: Some(crate::jmap::blob::attachment_blob_id(&m.aster_id, a.seq)),
            size: a.size,
            name: Some(a.name.clone()),
            content_type: attachment_part_type(&a.content_type),
            charset: is_text_attachment(a).then(|| "us-ascii".to_string()),
            disposition: Some(if inline { "inline" } else { "attachment" }.to_string()),
            cid: a
                .content_id
                .as_deref()
                .map(|c| c.trim_start_matches('<').trim_end_matches('>').to_string()),
            sub_parts: Vec::new(),
        }
    };
    let text_part = |section: &str, headers: HeaderList| Part {
        part_id: Some(section.to_string()),
        blob_id: Some(crate::jmap::blob::body_blob_id(&m.aster_id)),
        size: body_size,
        headers,
        content_type: if is_html { "text/html" } else { "text/plain" }.to_string(),
        charset: Some("utf-8".to_string()),
        ..Part::default()
    };
    let (inline_parts, regular_parts): (Vec<_>, Vec<_>) =
        attachments.iter().partition(|a| referenced.contains(&a.seq));
    let multipart = |content_type: &str, headers: HeaderList, sub_parts: Vec<Part>| Part {
        headers,
        content_type: content_type.to_string(),
        sub_parts,
        ..Part::default()
    };
    let body_structure = if attachments.is_empty() {
        text_part("1", top_headers.clone())
    } else if inline_parts.is_empty() {
        let mut parts = vec![text_part("1", headers_of("1"))];
        parts.extend(regular_parts.iter().enumerate().map(|(i, a)| attachment_part(format!("{}", i + 2), a)));
        multipart("multipart/mixed", top_headers.clone(), parts)
    } else if regular_parts.is_empty() {
        let mut parts = vec![text_part("1", headers_of("1"))];
        parts.extend(inline_parts.iter().enumerate().map(|(i, a)| attachment_part(format!("{}", i + 2), a)));
        multipart("multipart/related", top_headers.clone(), parts)
    } else {
        let mut related = vec![text_part("1.1", headers_of("1.1"))];
        related.extend(inline_parts.iter().enumerate().map(|(i, a)| attachment_part(format!("1.{}", i + 2), a)));
        let mut parts = vec![multipart("multipart/related", headers_of("1"), related)];
        parts.extend(regular_parts.iter().enumerate().map(|(i, a)| attachment_part(format!("{}", i + 2), a)));
        multipart("multipart/mixed", top_headers.clone(), parts)
    };
    let message_size = crate::jmap::mime::message_size(m, attachments);
    let bodies = derive_bodies(&body_structure);

    let mut body_values = serde_json::Map::new();
    if options.fetches_values() {
        let listed = |part: &Part, list: &[&Part]| list.iter().any(|p| p.part_id == part.part_id);
        let body_blob_id = crate::jmap::blob::body_blob_id(&m.aster_id);
        let mut all_parts = Vec::new();
        collect_parts(&body_structure, &mut all_parts);
        for part in all_parts.iter().filter(|p| p.content_type.starts_with("text/")) {
            let wanted = options.fetch_all
                || (options.fetch_text && listed(part, &bodies.text))
                || (options.fetch_html && listed(part, &bodies.html));
            if !wanted {
                continue;
            }
            let blob_id = part.blob_id.as_deref().unwrap_or_default();
            let content = if blob_id == body_blob_id {
                shown.text.is_some().then(|| (shown.with_notice(), false))
            } else {
                attachments
                    .iter()
                    .find(|a| crate::jmap::blob::attachment_blob_id(&m.aster_id, a.seq) == blob_id)
                    .and_then(attachment_text)
            };
            let Some((text, encoding_problem)) = content else { continue };
            let full = normalize_line_ends(&text);
            let part_is_html = part.content_type.starts_with("text/html");
            let (value, truncated) = truncate_value(&full, options.max_body_value_bytes, part_is_html);
            body_values.insert(
                part.part_id.clone().unwrap_or_default(),
                json!({"value": value, "isEncodingProblem": encoding_problem, "isTruncated": truncated}),
            );
        }
    }

    let project = |parts: &[&Part]| -> Value {
        Value::Array(parts.iter().map(|p| p.project(&options.body_properties, false)).collect())
    };

    let mut full = serde_json::Map::new();
    full.insert("id".to_string(), json!(m.aster_id));
    full.insert("blobId".to_string(), json!(m.aster_id));
    full.insert("threadId".to_string(), json!(m.thread_id.as_deref().unwrap_or(&m.aster_id)));
    full.insert("mailboxIds".to_string(), Value::Object(mailbox_ids));
    full.insert("keywords".to_string(), Value::Object(keywords));
    full.insert("size".to_string(), json!(message_size));
    full.insert("receivedAt".to_string(), json!(received_at));
    full.insert("messageId".to_string(), message_id.unwrap_or(Value::Null));
    let message_id_list = |key: &str| -> Value {
        let ids = meta
            .get(key)
            .and_then(|v| v.as_str())
            .map(crate::threading::reply_header_ids)
            .unwrap_or_default();
        if ids.is_empty() {
            Value::Null
        } else {
            json!(ids)
        }
    };
    full.insert("inReplyTo".to_string(), message_id_list("in_reply_to"));
    full.insert("references".to_string(), message_id_list("references"));
    full.insert("sender".to_string(), Value::Null);
    full.insert("from".to_string(), from);
    full.insert("to".to_string(), to);
    full.insert("cc".to_string(), meta_addresses(&meta, "cc"));
    full.insert("bcc".to_string(), meta_addresses(&meta, "bcc"));
    full.insert("replyTo".to_string(), meta_addresses(&meta, "reply_to"));
    full.insert("subject".to_string(), json!(subject));
    full.insert("sentAt".to_string(), json!(stored_date));
    full.insert("hasAttachment".to_string(), json!(attachment_count > 0 || !attachments.is_empty()));
    let preview = if shown.notice.is_empty() {
        preview_of(shown.text.as_deref(), is_html)
    } else {
        preview_of(Some(&shown.with_notice()), false)
    };
    full.insert("preview".to_string(), json!(preview));
    full.insert("bodyValues".to_string(), Value::Object(body_values));
    full.insert("textBody".to_string(), project(&bodies.text));
    full.insert("htmlBody".to_string(), project(&bodies.html));
    full.insert("attachments".to_string(), project(&bodies.attachments));
    if options.wants("bodyStructure") {
        full.insert("bodyStructure".to_string(), body_structure.project(&options.body_properties, true));
    }
    if options.wants("headers") {
        full.insert("headers".to_string(), headers_value(&top_headers));
    }
    for (name, prop) in &header_props {
        full.insert(name.clone(), header_property_value(&top_headers, prop));
    }

    match &options.properties {
        None => {
            full.retain(|key, _| DEFAULT_PROPERTIES.contains(&key.as_str()));
            Value::Object(full)
        }
        Some(props) => {
            let mut filtered = serde_json::Map::new();
            filtered.insert("id".to_string(), full.get("id").cloned().unwrap_or(Value::Null));
            for p in props {
                if let Some(v) = full.get(p) {
                    filtered.insert(p.clone(), v.clone());
                }
            }
            Value::Object(filtered)
        }
    }
}

fn parse_from(s: &Option<String>) -> Value {
    let Some(s) = s else { return Value::Null };
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return Value::Null;
    }
    if let (Some(open), Some(close)) = (trimmed.find('<'), trimmed.rfind('>')) {
        if close > open {
            let name = trimmed[..open].trim().trim_matches('"').to_string();
            let email = trimmed[open + 1..close].trim().to_string();
            return json!([{ "name": if name.is_empty() { Value::Null } else { Value::String(name) }, "email": email }]);
        }
    }
    json!([{ "name": Value::Null, "email": trimmed }])
}

fn parse_address_list(s: &Option<String>) -> Value {
    crate::address::jmap_addresses(s.as_deref())
}

fn meta_addresses(meta: &Value, key: &str) -> Value {
    crate::address::jmap_addresses(crate::address::meta_address_text(meta, key).as_deref())
}

fn preview_of(body: Option<&str>, is_html: bool) -> String {
    let Some(b) = body else { return String::new() };
    if is_html {
        return crate::jmap::preview::from_html(b);
    }
    let stripped: String = b
        .chars()
        .filter(|c| !c.is_control() || c.is_whitespace())
        .collect::<String>()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    stripped.chars().take(256).collect()
}

pub async fn query(ctx: &Arc<JmapContext>, args: Value) -> Result<Value, MethodError> {
    let account_id = ctx.require_account(&args).await?;
    let id_to_label = store::mailbox_id_to_label_map(&ctx.db);

    let requested_position = args.get("position").and_then(|v| v.as_i64()).unwrap_or(0);
    let limit = match args.get("limit").and_then(|v| v.as_i64()) {
        Some(n) if n < 0 => return Err(MethodError::invalid_args("limit must not be negative")),
        Some(n) => n.min(500),
        None => 50,
    };

    let filter = args.get("filter").filter(|f| !f.is_null());
    if let Some(filter) = filter {
        validate_filter(filter, 0)?;
    }

    let (where_sql, where_params) = build_filter(filter, &id_to_label);
    let mut params = where_params.clone();
    let order_sql = build_sort(args.get("sort"), &mut params)?;
    let sort_sql = format!("{}, m.aster_id", order_sql);

    let count_sql = format!("SELECT COUNT(*) FROM message_cache m WHERE 1=1 {}", where_sql);
    let total: i64 = ctx
        .db
        .with_conn(|conn| {
            conn.query_row(
                &count_sql,
                rusqlite::params_from_iter(where_params.iter()),
                |r| r.get(0),
            )
        })
        .unwrap_or(0);
    let position = match args.get("anchor").and_then(|v| v.as_str()) {
        Some(anchor) => {
            let offset = args.get("anchorOffset").and_then(|v| v.as_i64()).unwrap_or(0);
            let index_sql = format!(
                "SELECT rn FROM (SELECT m.aster_id, ROW_NUMBER() OVER ({}) - 1 AS rn FROM message_cache m WHERE 1=1 {}) WHERE aster_id = ?{}",
                sort_sql.trim_start(),
                where_sql,
                params.len() + 1
            );
            let mut bound = params.clone();
            bound.push(rusqlite::types::Value::Text(anchor.to_string()));
            let index: Option<i64> = ctx
                .db
                .with_conn(|conn| {
                    conn.query_row(&index_sql, rusqlite::params_from_iter(bound.iter()), |r| r.get(0))
                        .optional()
                })
                .map_err(|e| MethodError::new("serverError", e))?;
            let index = index.ok_or_else(|| MethodError::new("anchorNotFound", "anchor is not in the results"))?;
            index.saturating_add(offset).max(0)
        }
        None if requested_position < 0 => total.saturating_add(requested_position).max(0),
        None => requested_position,
    };

    let sql = format!(
        "SELECT m.aster_id FROM message_cache m WHERE 1=1 {} {} LIMIT ?{} OFFSET ?{}",
        where_sql,
        sort_sql,
        params.len() + 1,
        params.len() + 2
    );

    let ids: Vec<String> = ctx
        .db
        .with_conn(|conn| {
            let mut stmt = conn.prepare(&sql)?;
            let mut bound: Vec<rusqlite::types::Value> = params.clone();
            bound.push(rusqlite::types::Value::Integer(limit));
            bound.push(rusqlite::types::Value::Integer(position));
            let rows = stmt
                .query_map(rusqlite::params_from_iter(bound.iter()), |row| {
                    row.get::<_, String>(0)
                })?
                .collect::<std::result::Result<Vec<_>, _>>()?;
            Ok(rows)
        })
        .map_err(|e| MethodError::new("serverError", e))?;

    let state = ctx.db.jmap_state_get("Email").unwrap_or(0);
    Ok(json!({
        "accountId": account_id,
        "queryState": state.to_string(),
        "canCalculateChanges": false,
        "position": position,
        "total": total,
        "limit": limit,
        "ids": ids,
    }))
}

const KNOWN_FILTER_FIELDS: &[&str] = &[
    "inMailbox",
    "inMailboxOtherThan",
    "before",
    "after",
    "minSize",
    "maxSize",
    "allInThreadHaveKeyword",
    "someInThreadHaveKeyword",
    "noneInThreadHaveKeyword",
    "hasKeyword",
    "notKeyword",
    "hasAttachment",
    "text",
    "from",
    "to",
    "cc",
    "bcc",
    "subject",
    "body",
    "header",
];

const SEARCHABLE_HEADERS: &[&str] = &[
    "message-id",
    "in-reply-to",
    "references",
    "subject",
    "from",
    "to",
    "cc",
    "bcc",
    "reply-to",
];

fn unsupported_filter(description: impl Into<String>) -> MethodError {
    MethodError::new("unsupportedFilter", description)
}

fn invalid_filter_property(property: &str, expected: &str) -> MethodError {
    MethodError::invalid_args(format!("filter property {} must be {}", property, expected))
}

fn validate_filter(f: &Value, depth: usize) -> Result<(), MethodError> {
    if depth > MAX_FILTER_DEPTH {
        return Err(unsupported_filter("filter is nested too deeply"));
    }
    let Some(obj) = f.as_object() else {
        return Err(MethodError::invalid_args("a filter must be an object"));
    };
    if let Some(operator) = obj.get("operator") {
        if !matches!(operator.as_str(), Some("AND" | "OR" | "NOT")) {
            return Err(MethodError::invalid_args("operator must be AND, OR or NOT"));
        }
        let Some(conditions) = obj.get("conditions").and_then(|v| v.as_array()) else {
            return Err(MethodError::invalid_args("conditions must be a list of filters"));
        };
        for condition in conditions {
            validate_filter(condition, depth + 1)?;
        }
        return Ok(());
    }
    for (key, value) in obj {
        if !KNOWN_FILTER_FIELDS.contains(&key.as_str()) {
            return Err(unsupported_filter(format!("unknown filter property: {}", key)));
        }
        match key.as_str() {
            "inMailboxOtherThan" => {
                let all_ids = value
                    .as_array()
                    .is_some_and(|list| list.iter().all(|v| v.is_string()));
                if !all_ids {
                    return Err(invalid_filter_property(key, "a list of mailbox ids"));
                }
            }
            "minSize" | "maxSize" => {
                if value.as_i64().is_none() {
                    return Err(invalid_filter_property(key, "an integer"));
                }
            }
            "hasAttachment" => {
                if !value.is_boolean() {
                    return Err(invalid_filter_property(key, "a boolean"));
                }
            }
            "header" => validate_header_filter(value)?,
            _ => {
                if !value.is_string() {
                    return Err(invalid_filter_property(key, "a string"));
                }
            }
        }
    }
    Ok(())
}

fn header_filter_parts(value: &Value) -> Option<(String, Option<String>)> {
    let list = value.as_array()?;
    let name = list.first()?.as_str()?.trim().to_ascii_lowercase();
    match list.len() {
        1 => Some((name, None)),
        2 => Some((name, Some(list[1].as_str()?.to_string()))),
        _ => None,
    }
}

fn validate_header_filter(value: &Value) -> Result<(), MethodError> {
    let Some((name, _)) = header_filter_parts(value) else {
        return Err(invalid_filter_property(
            "header",
            "a list of a header name and an optional value",
        ));
    };
    if !SEARCHABLE_HEADERS.contains(&name.as_str()) {
        return Err(unsupported_filter(format!("cannot search the {} header", name)));
    }
    Ok(())
}

fn build_filter(
    filter: Option<&Value>,
    id_to_label: &HashMap<String, String>,
) -> (String, Vec<rusqlite::types::Value>) {
    let mut params: Vec<rusqlite::types::Value> = Vec::new();
    let Some(f) = filter else { return (String::new(), params) };
    let body = build_filter_expr(f, id_to_label, &mut params, 0);
    if body.is_empty() {
        (String::new(), params)
    } else {
        (format!(" AND ({})", body), params)
    }
}

const MAX_FILTER_DEPTH: usize = 32;

fn build_filter_expr(
    f: &Value,
    id_to_label: &HashMap<String, String>,
    params: &mut Vec<rusqlite::types::Value>,
    depth: usize,
) -> String {
    if depth > MAX_FILTER_DEPTH {
        return String::new();
    }
    let Some(obj) = f.as_object() else { return String::new() };

    if let Some(op) = obj.get("operator").and_then(|v| v.as_str()) {
        let Some(conds) = obj.get("conditions").and_then(|v| v.as_array()) else {
            return String::new();
        };
        let parts: Vec<String> = conds
            .iter()
            .map(|c| build_filter_expr(c, id_to_label, params, depth + 1))
            .filter(|s| !s.is_empty())
            .map(|s| format!("({})", s))
            .collect();
        return match op {
            "AND" => if parts.is_empty() { "1=1".into() } else { parts.join(" AND ") },
            "OR" => if parts.is_empty() { "1=0".into() } else { parts.join(" OR ") },
            "NOT" => if parts.is_empty() { "1=1".into() } else { format!("NOT ({})", parts.join(" OR ")) },
            _ => String::new(),
        };
    }

    build_condition(obj, id_to_label, params)
}

fn build_condition(
    obj: &serde_json::Map<String, Value>,
    id_to_label: &HashMap<String, String>,
    params: &mut Vec<rusqlite::types::Value>,
) -> String {
    let mut parts: Vec<String> = Vec::new();

    if let Some(mb_id) = obj.get("inMailbox").and_then(|v| v.as_str()) {
        if let Some(label) = id_to_label.get(mb_id) {
            parts.push(format!("m.folder = ?{}", params.len() + 1));
            params.push(rusqlite::types::Value::Text(label.clone()));
        } else {
            parts.push("1=0".to_string());
        }
    }
    if let Some(arr) = obj.get("inMailboxOtherThan").and_then(|v| v.as_array()) {
        let labels: Vec<String> = arr
            .iter()
            .filter_map(|v| v.as_str())
            .filter_map(|s| id_to_label.get(s).cloned())
            .collect();
        for lbl in labels {
            parts.push(format!("m.folder != ?{}", params.len() + 1));
            params.push(rusqlite::types::Value::Text(lbl));
        }
    }
    if let Some(s) = obj.get("subject").and_then(|v| v.as_str()) {
        push_fts_clause(&mut parts, params, "subject", s);
    }
    if let Some(s) = obj.get("from").and_then(|v| v.as_str()) {
        push_fts_clause(&mut parts, params, "sender", s);
    }
    if let Some(s) = obj.get("to").and_then(|v| v.as_str()) {
        push_fts_clause(&mut parts, params, "recipients", s);
    }
    if let Some(s) = obj.get("body").and_then(|v| v.as_str()) {
        push_fts_clause(&mut parts, params, "body_text", s);
    }
    if let Some(s) = obj.get("text").and_then(|v| v.as_str()) {
        push_fts_clause(&mut parts, params, "", s);
    }
    if let Some(min) = obj.get("minSize").and_then(|v| v.as_i64()) {
        parts.push(format!("m.size >= ?{}", params.len() + 1));
        params.push(rusqlite::types::Value::Integer(min));
    }
    if let Some(max) = obj.get("maxSize").and_then(|v| v.as_i64()) {
        parts.push(format!("m.size < ?{}", params.len() + 1));
        params.push(rusqlite::types::Value::Integer(max));
    }
    if let Some(before) = obj.get("before").and_then(|v| v.as_str()) {
        parts.push(format!("julianday(m.date) < julianday(?{})", params.len() + 1));
        params.push(rusqlite::types::Value::Text(before.to_string()));
    }
    if let Some(after) = obj.get("after").and_then(|v| v.as_str()) {
        parts.push(format!("julianday(m.date) >= julianday(?{})", params.len() + 1));
        params.push(rusqlite::types::Value::Text(after.to_string()));
    }
    if let Some(keyword) = obj.get("hasKeyword").and_then(|v| v.as_str()) {
        parts.push(keyword_clause("m", keyword, params));
    }
    if let Some(keyword) = obj.get("notKeyword").and_then(|v| v.as_str()) {
        parts.push(format!("NOT {}", keyword_clause("m", keyword, params)));
    }
    if let Some(keyword) = obj.get("someInThreadHaveKeyword").and_then(|v| v.as_str()) {
        parts.push(format!(
            "EXISTS (SELECT 1 FROM message_cache th WHERE {} AND {})",
            same_thread("th"),
            keyword_clause("th", keyword, params)
        ));
    }
    if let Some(keyword) = obj.get("noneInThreadHaveKeyword").and_then(|v| v.as_str()) {
        parts.push(format!(
            "NOT EXISTS (SELECT 1 FROM message_cache th WHERE {} AND {})",
            same_thread("th"),
            keyword_clause("th", keyword, params)
        ));
    }
    if let Some(keyword) = obj.get("allInThreadHaveKeyword").and_then(|v| v.as_str()) {
        parts.push(format!(
            "NOT EXISTS (SELECT 1 FROM message_cache th WHERE {} AND NOT {})",
            same_thread("th"),
            keyword_clause("th", keyword, params)
        ));
    }
    if let Some(wanted) = obj.get("hasAttachment").and_then(|v| v.as_bool()) {
        let has = has_attachment_sql("m");
        parts.push(if wanted { has } else { format!("NOT {}", has) });
    }
    if let Some(s) = obj.get("cc").and_then(|v| v.as_str()) {
        push_text_clause(&mut parts, params, &meta_text_sql("m", "cc"), s);
    }
    if let Some(s) = obj.get("bcc").and_then(|v| v.as_str()) {
        push_text_clause(&mut parts, params, &meta_text_sql("m", "bcc"), s);
    }
    if let Some((name, value)) = obj.get("header").and_then(header_filter_parts) {
        if let Some(column) = header_column_sql(&name) {
            match value {
                Some(wanted) if holds_message_ids(&name) => push_text_clause(
                    &mut parts,
                    params,
                    &format!("replace(replace({}, '<', ''), '>', '')", column),
                    &wanted.replace(['<', '>'], " "),
                ),
                Some(wanted) => push_text_clause(&mut parts, params, &column, &wanted),
                None => parts.push(header_present_sql(&column)),
            }
        }
    }

    parts.join(" AND ")
}

fn keyword_clause(
    alias: &str,
    keyword: &str,
    params: &mut Vec<rusqlite::types::Value>,
) -> String {
    let keyword = keyword.to_ascii_lowercase();
    let slot = params.len() + 1;
    params.push(rusqlite::types::Value::Text(keyword.clone()));
    let stored = format!(
        "EXISTS (SELECT 1 FROM message_keywords k WHERE k.aster_id = {alias}.aster_id AND k.keyword = ?{slot}) \
         OR EXISTS (SELECT 1 FROM message_tag g JOIN custom_tag ct ON ct.tag_token = g.tag_token \
         WHERE g.aster_id = {alias}.aster_id AND ct.keyword = ?{slot})"
    );
    match keyword_bit(&keyword) {
        0 => format!("({})", stored),
        bit => format!("(({alias}.flags & {bit}) != 0 OR {stored})"),
    }
}

fn same_thread(alias: &str) -> String {
    format!(
        "({alias}.thread_id = COALESCE(m.thread_id, m.aster_id) \
         OR ({alias}.thread_id IS NULL AND {alias}.aster_id = COALESCE(m.thread_id, m.aster_id)))"
    )
}

fn has_attachment_sql(alias: &str) -> String {
    format!(
        "(COALESCE({}, 0) > 0 OR EXISTS (SELECT 1 FROM message_attachment att WHERE att.aster_id = {alias}.aster_id))",
        meta_sql(alias, "attachment_count")
    )
}

fn meta_sql(alias: &str, key: &str) -> String {
    format!(
        "CASE WHEN {alias}.raw_headers IS NOT NULL AND json_valid({alias}.raw_headers) \
         THEN json_extract({alias}.raw_headers, '$.{key}') END"
    )
}

fn meta_text_sql(alias: &str, key: &str) -> String {
    format!("CAST({} AS TEXT)", meta_sql(alias, key))
}

fn header_column_sql(name: &str) -> Option<String> {
    Some(match name {
        "message-id" => format!("COALESCE(m.message_id, {})", meta_text_sql("m", "message_id")),
        "in-reply-to" => meta_text_sql("m", "in_reply_to"),
        "references" => meta_text_sql("m", "references"),
        "subject" => "m.subject".to_string(),
        "from" => "m.sender".to_string(),
        "to" => "m.recipients".to_string(),
        "cc" => meta_text_sql("m", "cc"),
        "bcc" => meta_text_sql("m", "bcc"),
        "reply-to" => meta_text_sql("m", "reply_to"),
        _ => return None,
    })
}

fn holds_message_ids(name: &str) -> bool {
    matches!(name, "message-id" | "in-reply-to" | "references")
}

fn header_present_sql(column_sql: &str) -> String {
    format!("COALESCE({}, '') != ''", column_sql)
}

fn push_text_clause(
    parts: &mut Vec<String>,
    params: &mut Vec<rusqlite::types::Value>,
    column_sql: &str,
    raw: &str,
) {
    if raw.trim().is_empty() {
        parts.push(header_present_sql(column_sql));
        return;
    }
    for word in raw.split_whitespace() {
        parts.push(format!(
            "instr(lower(COALESCE({}, '')), ?{}) > 0",
            column_sql,
            params.len() + 1
        ));
        params.push(rusqlite::types::Value::Text(word.to_ascii_lowercase()));
    }
}

fn push_fts_clause(
    parts: &mut Vec<String>,
    params: &mut Vec<rusqlite::types::Value>,
    column: &str,
    raw: &str,
) {
    let q = sanitize_fts_term(raw);
    if q.is_empty() {
        return;
    }
    let match_expr = if column.is_empty() {
        q
    } else {
        format!("{}: {}", column, q)
    };
    parts.push(format!(
        "m.aster_id IN (SELECT aster_id FROM message_fts WHERE message_fts MATCH ?{})",
        params.len() + 1
    ));
    params.push(rusqlite::types::Value::Text(match_expr));
}

fn sanitize_fts_term(input: &str) -> String {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let tokens: Vec<String> = trimmed
        .split_whitespace()
        .filter_map(|tok| {
            let cleaned: String = tok
                .chars()
                .filter(|c| {
                    c.is_alphanumeric()
                        || *c == '\''
                        || *c == '-'
                        || *c == '_'
                        || *c == '@'
                        || *c == '.'
                })
                .collect();
            if cleaned.is_empty() {
                None
            } else {
                Some(format!("\"{}\"", cleaned.replace('"', "\"\"")))
            }
        })
        .collect();
    tokens.join(" ")
}

pub const QUERY_SORT_PROPERTIES: &[&str] = &[
    "receivedAt",
    "sentAt",
    "from",
    "to",
    "cc",
    "subject",
    "size",
    "hasKeyword",
    "someInThreadHaveKeyword",
    "allInThreadHaveKeyword",
];

#[cfg(test)]
pub fn sort_is_honoured(property: &str) -> bool {
    let comparator = json!([{"property": property, "keyword": "$flagged", "isAscending": true}]);
    let default = build_sort(None, &mut Vec::new()).unwrap();
    matches!(build_sort(Some(&comparator), &mut Vec::new()), Ok(sql) if sql != default)
}

const SORT_COLLATION: &str = "i;ascii-casemap";

fn build_sort(
    sort: Option<&Value>,
    params: &mut Vec<rusqlite::types::Value>,
) -> Result<String, MethodError> {
    let default = " ORDER BY julianday(m.date) DESC".to_string();
    let Some(sort) = sort.filter(|v| !v.is_null()) else {
        return Ok(default);
    };
    let Some(arr) = sort.as_array() else {
        return Err(MethodError::invalid_args("sort must be a list of comparators"));
    };
    if arr.is_empty() {
        return Ok(default);
    }
    let mut parts = Vec::new();
    for item in arr {
        let Some(prop) = item.get("property").and_then(|v| v.as_str()) else {
            return Err(MethodError::invalid_args("a sort comparator needs a property"));
        };
        let ascending = match item.get("isAscending") {
            None | Some(Value::Null) => true,
            Some(Value::Bool(b)) => *b,
            Some(_) => return Err(MethodError::invalid_args("isAscending must be a boolean")),
        };
        if let Some(collation) = item.get("collation").and_then(|v| v.as_str()) {
            if !collation.eq_ignore_ascii_case(SORT_COLLATION) {
                return Err(MethodError::new(
                    "unsupportedSort",
                    format!("unsupported collation: {}", collation),
                ));
            }
        }
        let direction = if ascending { "ASC" } else { "DESC" };
        let column = match prop {
            "receivedAt" | "sentAt" => "julianday(m.date)".to_string(),
            "from" => "m.sender COLLATE NOCASE".to_string(),
            "to" => "m.recipients COLLATE NOCASE".to_string(),
            "cc" => format!("{} COLLATE NOCASE", meta_text_sql("m", "cc")),
            "subject" => "m.subject COLLATE NOCASE".to_string(),
            "size" => "m.size".to_string(),
            "hasKeyword" | "someInThreadHaveKeyword" | "allInThreadHaveKeyword" => {
                let Some(keyword) = item.get("keyword").and_then(|v| v.as_str()) else {
                    return Err(MethodError::invalid_args(format!(
                        "sorting by {} needs a keyword",
                        prop
                    )));
                };
                let test = match prop {
                    "hasKeyword" => keyword_clause("m", keyword, params),
                    "someInThreadHaveKeyword" => format!(
                        "EXISTS (SELECT 1 FROM message_cache th WHERE {} AND {})",
                        same_thread("th"),
                        keyword_clause("th", keyword, params)
                    ),
                    _ => format!(
                        "NOT EXISTS (SELECT 1 FROM message_cache th WHERE {} AND NOT {})",
                        same_thread("th"),
                        keyword_clause("th", keyword, params)
                    ),
                };
                format!("(CASE WHEN {} THEN 1 ELSE 0 END)", test)
            }
            other => {
                return Err(MethodError::new(
                    "unsupportedSort",
                    format!("unsupported sort property: {}", other),
                ))
            }
        };
        parts.push(format!("{} {}", column, direction));
    }
    Ok(format!(" ORDER BY {}", parts.join(", ")))
}

pub async fn query_changes(_ctx: &Arc<JmapContext>, _args: Value) -> Result<Value, MethodError> {
    Err(MethodError::new(
        "cannotCalculateChanges",
        "queryChanges not supported; re-query",
    ))
}

pub async fn changes(ctx: &Arc<JmapContext>, args: Value) -> Result<Value, MethodError> {
    let account_id = ctx.require_account(&args).await?;
    let since = args
        .get("sinceState")
        .and_then(|v| v.as_str())
        .and_then(|s| s.parse::<i64>().ok())
        .ok_or_else(|| MethodError::invalid_args("sinceState required"))?;
    let max_changes = crate::jmap::methods::max_changes_arg(&args)?;
    let (entries, _partial_state, too_old, has_more) = ctx
        .db
        .jmap_changes_since_limited("Email", since, max_changes)
        .map_err(|e| MethodError::new("serverError", e))?;
    if too_old {
        return Err(MethodError::new(
            "cannotCalculateChanges",
            "sinceState too old",
        ));
    }
    let new_state = if has_more { _partial_state } else { ctx.db.jmap_state_get("Email").unwrap_or(since) };
    let (created, updated, destroyed) =
        crate::jmap::methods::mailbox::partition_ops(entries);
    Ok(json!({
        "accountId": account_id,
        "oldState": since.to_string(),
        "newState": new_state.to_string(),
        "hasMoreChanges": has_more,
        "created": created,
        "updated": updated,
        "destroyed": destroyed,
    }))
}

fn keyword_bit(kw: &str) -> u32 {
    match kw {
        "$seen" => 1,
        "$answered" => 2,
        "$flagged" => 4,
        "$deleted" => 8,
        "$draft" => 16,
        "$forwarded" => 32,
        _ => 0,
    }
}

fn move_flags_for_label(label: &str) -> Option<Value> {
    match label {
        "archive" => Some(json!({"is_archived": true, "is_trashed": false, "is_spam": false})),
        "trash" => Some(json!({"is_trashed": true, "is_archived": false})),
        "spam" => Some(json!({"is_spam": true, "is_archived": false, "is_trashed": false})),
        "inbox" => Some(json!({"is_archived": false, "is_trashed": false, "is_spam": false})),
        _ => None,
    }
}

// Patch keys are JSON pointers with an implicit leading "/" (RFC 8620 5.3),
// so "keywords/$seen" and "/keywords/$seen" name the same path. Returns the
// key as "keywords", "mailboxIds", "/keywords/<kw>" or "/mailboxIds/<id>".
pub(super) fn normalize_patch_key(key: &str) -> Option<String> {
    let path = key.strip_prefix('/').unwrap_or(key);
    let mut segments = path.split('/').map(|s| s.replace("~1", "/").replace("~0", "~"));
    let property = segments.next()?;
    if property != "keywords" && property != "mailboxIds" {
        return None;
    }
    match (segments.next(), segments.next()) {
        (None, _) => Some(property),
        (Some(member), None) => Some(format!("/{}/{}", property, member)),
        _ => None,
    }
}

enum PatchOutcome {
    Applied,
    Rejected(Value),
}

fn is_tag_keyword(keyword: &str, slots: &[Option<String>]) -> bool {
    keyword_bit(keyword) == 0
        && (!crate::tags::is_local_keyword(keyword) || crate::tags::slot_is_mapped(slots, keyword))
}

fn tag_error(e: crate::tag_ops::TagOpError) -> Value {
    use crate::tag_ops::TagOpError;
    match e {
        TagOpError::Invalid(description) => json!({
            "type": "invalidProperties",
            "properties": ["keywords"],
            "description": description
        }),
        TagOpError::LimitReached => json!({
            "type": "overQuota",
            "description": "your plan's label limit is reached"
        }),
        TagOpError::TooManyNew => json!({
            "type": "overQuota",
            "description": "too many new labels in one request"
        }),
        TagOpError::Locked => json!({
            "type": "forbidden",
            "description": "unlock Aster Bridge to change labels"
        }),
        TagOpError::Busy => json!({
            "type": "rateLimit",
            "description": "too many requests; try again shortly"
        }),
        TagOpError::AlreadyExists
        | TagOpError::NotFound
        | TagOpError::ParentRejected
        | TagOpError::Server(_) => json!({
            "type": "serverFail",
            "description": "could not update labels"
        }),
    }
}

fn unfinished(rejection: Value) -> Value {
    json!({"type": "serverFail", "description": rejection["description"]})
}

fn invalid_keywords() -> Value {
    json!({
        "type": "invalidProperties",
        "properties": ["keywords"],
        "description": "a keyword cannot be used as a label"
    })
}

fn enabled_tag_keywords(patch_obj: &serde_json::Map<String, Value>, slots: &[Option<String>]) -> Vec<String> {
    let enabled = |v: &Value| v.as_bool().unwrap_or(false);
    if let Some(kw_obj) = patch_obj.get("keywords").and_then(|v| v.as_object()) {
        return kw_obj
            .iter()
            .filter(|(k, v)| enabled(v) && is_tag_keyword(k, slots))
            .map(|(k, _)| k.clone())
            .collect();
    }
    patch_obj
        .iter()
        .filter(|(_, v)| enabled(v))
        .filter_map(|(k, _)| k.strip_prefix("/keywords/"))
        .filter(|keyword| is_tag_keyword(keyword, slots))
        .map(|keyword| keyword.to_string())
        .collect()
}

fn has_unmappable_keyword(db: &crate::db::Database, patch_obj: &serde_json::Map<String, Value>) -> bool {
    let slots = db.builtin_tag_slots().unwrap_or_default();
    let wanted = enabled_tag_keywords(patch_obj, &slots);
    if wanted.is_empty() {
        return false;
    }
    let tags = db.list_custom_tags().unwrap_or_default();
    wanted.iter().any(|keyword| {
        crate::tags::slot_tag(&tags, &slots, keyword).is_none()
            && crate::tags::find_by_keyword(&tags, keyword).is_none()
            && crate::tags::name_for_keyword(keyword).is_none()
    })
}

async fn apply_tag_keywords(
    ctx: &Arc<JmapContext>,
    access_token: &str,
    id: &str,
    patch_obj: &serde_json::Map<String, Value>,
    label_budget: &mut usize,
) -> Result<(), Value> {
    let enabled = |v: &Value| v.as_bool().unwrap_or(false);
    let slots = ctx.db.builtin_tag_slots().unwrap_or_default();
    let mut steps: Vec<(i8, Vec<String>)> = Vec::new();
    if let Some(kw_obj) = patch_obj.get("keywords").and_then(|v| v.as_object()) {
        let given: Vec<String> = kw_obj
            .iter()
            .filter(|(k, v)| enabled(v) && is_tag_keyword(k, &slots))
            .map(|(k, _)| k.clone())
            .collect();
        steps.push((0, given));
    } else {
        let mut adds: Vec<String> = Vec::new();
        let mut removes: Vec<String> = Vec::new();
        for (k, v) in patch_obj {
            let Some(keyword) = k.strip_prefix("/keywords/").filter(|kw| is_tag_keyword(kw, &slots)) else {
                continue;
            };
            if enabled(v) {
                adds.push(keyword.to_string());
            } else {
                removes.push(keyword.to_string());
            }
        }
        if !adds.is_empty() {
            steps.push((1, adds));
        }
        if !removes.is_empty() {
            steps.push((-1, removes));
        }
    }
    if steps.is_empty() {
        return Ok(());
    }
    let identity_key = ctx.session.read().await.identity_key.clone();
    let ids = [id.to_string()];
    let mut is_changed = false;
    for (op, keywords) in steps {
        let outcome = crate::tag_ops::apply_keywords(
            &ctx.db,
            &ctx.client,
            access_token,
            identity_key.as_deref(),
            &ids,
            op,
            &keywords,
            label_budget,
        )
        .await;
        is_changed |= !outcome.changed.is_empty();
        if !outcome.unmapped.is_empty() || outcome.error.is_some() {
            if !outcome.changed.is_empty() {
                let refs: Vec<&str> = outcome.changed.iter().map(|changed| changed.as_str()).collect();
                let _ = ctx.db.jmap_record_updated_batch("Email", &refs);
            }
            let rejection = match outcome.error {
                Some(e) if outcome.unmapped.is_empty() => tag_error(e),
                _ => invalid_keywords(),
            };
            return Err(if is_changed { unfinished(rejection) } else { rejection });
        }
    }
    Ok(())
}

async fn apply_update_patch(
    ctx: &Arc<JmapContext>,
    access_token: &str,
    id_to_label: &HashMap<String, String>,
    id: &str,
    patch: &Value,
    mailbox_counts_touched: &mut bool,
    label_budget: &mut usize,
) -> PatchOutcome {
    let Some(patch_obj) = patch.as_object() else {
        return PatchOutcome::Rejected(
            json!({"type": "invalidPatch", "description": "patch must be an object"}),
        );
    };

    let mut normalized = serde_json::Map::new();
    for (k, v) in patch_obj {
        let Some(key) = normalize_patch_key(k) else {
            return PatchOutcome::Rejected(json!({
                "type": "invalidProperties",
                "properties": [k],
                "description": "only keywords and mailboxIds updates are supported"
            }));
        };
        normalized.insert(key, v.clone());
    }
    let patch_obj = &normalized;

    let existing = match ctx.db.get_cached_message(id) {
        Ok(Some(m)) => m,
        _ => {
            return PatchOutcome::Rejected(json!({"type": "notFound"}));
        }
    };

    if has_unmappable_keyword(&ctx.db, patch_obj) {
        return PatchOutcome::Rejected(invalid_keywords());
    }

    let mut move_target: Option<String> = None;
    if let Some(mb_obj) = patch_obj.get("mailboxIds").and_then(|v| v.as_object()) {
        let targets: Vec<&String> = mb_obj
            .iter()
            .filter(|(_, v)| v.as_bool().unwrap_or(false))
            .map(|(k, _)| k)
            .collect();
        if targets.len() != 1 {
            return PatchOutcome::Rejected(json!({
                "type": "invalidProperties",
                "properties": ["mailboxIds"],
                "description": "message must belong to exactly one mailbox"
            }));
        }
        match id_to_label.get(targets[0]) {
            Some(l) => move_target = Some(l.clone()),
            None => {
                return PatchOutcome::Rejected(json!({
                    "type": "invalidProperties",
                    "properties": ["mailboxIds"],
                    "description": "unknown mailbox id"
                }));
            }
        }
    } else {
        let adds: Vec<String> = patch_obj
            .iter()
            .filter_map(|(k, v)| {
                k.strip_prefix("/mailboxIds/")
                    .filter(|_| v.as_bool().unwrap_or(false))
                    .map(|s| s.to_string())
            })
            .collect();
        if adds.len() > 1 {
            return PatchOutcome::Rejected(json!({
                "type": "invalidProperties",
                "properties": ["mailboxIds"],
                "description": "message must belong to exactly one mailbox"
            }));
        }
        if let Some(mbid) = adds.first() {
            match id_to_label.get(mbid) {
                Some(l) => move_target = Some(l.clone()),
                None => {
                    return PatchOutcome::Rejected(json!({
                        "type": "invalidProperties",
                        "properties": ["mailboxIds"],
                        "description": "unknown mailbox id"
                    }));
                }
            }
        } else if patch_obj.keys().any(|k| k.starts_with("/mailboxIds/")) {
            return PatchOutcome::Rejected(json!({
                "type": "invalidProperties",
                "properties": ["mailboxIds"],
                "description": "message must belong to exactly one mailbox"
            }));
        }
    }

    let mut is_moved = false;
    if let Some(target) = &move_target {
        if target != &existing.folder {
            if target == "spam" && ctx.db.is_system_message(id) {
                return PatchOutcome::Rejected(json!({
                    "type": "forbidden",
                    "description": "system messages cannot be moved to this mailbox"
                }));
            }
            let target_token = crate::folders::token_of_label(target);
            let source_token = crate::folders::token_of_label(&existing.folder);
            let backend_flags = match (target_token, existing.folder.as_str()) {
                (Some(_), "drafts") => None,
                (Some(_), _) => move_flags_for_label("inbox"),
                (None, _) => move_flags_for_label(target),
            };
            let Some(backend_flags) = backend_flags else {
                return PatchOutcome::Rejected(json!({
                    "type": "invalidProperties",
                    "properties": ["mailboxIds"],
                    "description": "cannot move messages into that mailbox"
                }));
            };
            let ids = vec![id.to_string()];
            let relabel = match (target_token, source_token) {
                (Some(label), _) => ctx.client.move_to_folder(access_token, &ids, label).await,
                (None, Some(label)) => ctx.client.remove_from_folder(access_token, &ids, label).await,
                (None, None) => Ok(()),
            };
            if let Err(e) = relabel {
                return PatchOutcome::Rejected(
                    json!({"type": "serverFail", "description": e.to_string()}),
                );
            }
            if let Err(e) = ctx
                .client
                .set_mailbox_flags(access_token, id, backend_flags)
                .await
            {
                return PatchOutcome::Rejected(
                    json!({"type": "serverFail", "description": e.to_string()}),
                );
            }
            let _ = ctx.db.set_folder_if_changed(id, target);
            let _ = ctx.db.assign_uid_if_missing(target, id);
            *mailbox_counts_touched = true;
            is_moved = true;
        }
    }

    if let Err(rejection) = apply_tag_keywords(ctx, access_token, id, patch_obj, label_budget).await {
        return PatchOutcome::Rejected(if is_moved { unfinished(rejection) } else { rejection });
    }

    let old_flags = ctx.db.get_message_flags_by_id(id).unwrap_or(existing.flags) as u32;
    let mut new_flags = old_flags;
    if let Some(kw_obj) = patch_obj.get("keywords").and_then(|v| v.as_object()) {
        new_flags = 0;
        for (k, v) in kw_obj {
            if v.as_bool().unwrap_or(false) {
                new_flags |= keyword_bit(k);
            }
        }
    } else {
        for (k, v) in patch_obj {
            if let Some(kw) = k.strip_prefix("/keywords/") {
                let bit = keyword_bit(kw);
                if bit != 0 {
                    if v.as_bool().unwrap_or(false) {
                        new_flags |= bit;
                    } else {
                        new_flags &= !bit;
                    }
                }
            }
        }
    }

    if new_flags != old_flags {
        let seen_changed = (old_flags & 1) != (new_flags & 1);
        let star_changed = (old_flags & 4) != (new_flags & 4);
        if seen_changed {
            if let Err(e) = ctx
                .client
                .set_read_status(access_token, id, (new_flags & 1) != 0)
                .await
            {
                return PatchOutcome::Rejected(
                    json!({"type": "serverFail", "description": e.to_string()}),
                );
            }
            *mailbox_counts_touched = true;
        }
        if star_changed {
            if let Err(e) = ctx
                .client
                .set_mailbox_flags(
                    access_token,
                    id,
                    json!({"is_starred": (new_flags & 4) != 0}),
                )
                .await
            {
                return PatchOutcome::Rejected(
                    json!({"type": "serverFail", "description": e.to_string()}),
                );
            }
        }
        if let Err(e) = ctx.db.set_message_flags_by_id(id, new_flags as i64) {
            return PatchOutcome::Rejected(json!({"type": "serverFail", "description": e}));
        }
    }

    PatchOutcome::Applied
}

pub async fn set(
    ctx: &Arc<JmapContext>,
    args: Value,
    _created_ids_out: &mut HashMap<String, String>,
) -> Result<Value, MethodError> {
    let account_id = ctx.require_account(&args).await?;
    let old_state = ctx.db.jmap_state_get("Email").unwrap_or(0);
    if let Some(expected) = args.get("ifInState").and_then(|v| v.as_str()) {
        if expected != old_state.to_string() {
            return Err(MethodError::new("stateMismatch", "email state has changed"));
        }
    }

    let creates = args.get("create").and_then(|v| v.as_object()).cloned().unwrap_or_default();
    let updates = args.get("update").and_then(|v| v.as_object()).cloned().unwrap_or_default();
    let destroys: Vec<String> = args
        .get("destroy")
        .and_then(|v| v.as_array())
        .map(|a| a.iter().filter_map(|v| v.as_str().map(|s| s.to_string())).collect())
        .unwrap_or_default();

    if updates.len() + destroys.len() + creates.len() > super::MAX_OBJECTS_IN_SET {
        return Err(MethodError::new(
            "requestTooLarge",
            format!("exceeds maxObjectsInSet ({})", super::MAX_OBJECTS_IN_SET),
        ));
    }

    let access_token = ctx.session.read().await.access_token.clone();
    let id_to_label = store::mailbox_id_to_label_map(&ctx.db);

    let mut not_created = serde_json::Map::new();
    for (creation_id, _) in &creates {
        not_created.insert(
            creation_id.clone(),
            json!({
                "type": "forbidden",
                "description": "creating messages through the bridge is not supported; use the Aster app"
            }),
        );
    }

    let mut updated = serde_json::Map::new();
    let mut not_updated = serde_json::Map::new();
    let mut destroyed: Vec<String> = Vec::new();
    let mut not_destroyed = serde_json::Map::new();
    let mut mailbox_counts_touched = false;
    let mut label_budget = crate::tag_ops::MAX_CREATED_PER_COMMAND;

    for (id, patch) in &updates {
        match apply_update_patch(
            ctx,
            &access_token,
            &id_to_label,
            id,
            patch,
            &mut mailbox_counts_touched,
            &mut label_budget,
        )
        .await
        {
            PatchOutcome::Applied => {
                updated.insert(id.clone(), Value::Null);
            }
            PatchOutcome::Rejected(err) => {
                not_updated.insert(id.clone(), err);
            }
        }
    }

    for id in &destroys {
        let cached = match ctx.db.get_cached_message(id).ok().flatten() {
            Some(m) => m,
            None => {
                not_destroyed.insert(id.clone(), json!({"type": "notFound"}));
                continue;
            }
        };
        if cached.folder == "drafts" {
            match ctx.client.delete_draft(&access_token, id).await {
                Ok(_) => {
                    let _ = ctx.db.delete_message_by_aster_id(id);
                    destroyed.push(id.clone());
                    mailbox_counts_touched = true;
                    continue;
                }
                Err(ref e) if is_not_found(e) => {}
                Err(e) => {
                    not_destroyed.insert(
                        id.clone(),
                        json!({"type": "serverFail", "description": e.to_string()}),
                    );
                    continue;
                }
            }
        }
        match ctx.client.delete_mail_item_permanent(&access_token, id).await {
            Ok(_) => {
                let _ = ctx.db.delete_message_by_aster_id(id);
                destroyed.push(id.clone());
                mailbox_counts_touched = true;
            }
            Err(ref e) if is_not_found(e) => {
                let _ = ctx.db.delete_message_by_aster_id(id);
                destroyed.push(id.clone());
                mailbox_counts_touched = true;
            }
            Err(e) => {
                not_destroyed.insert(
                    id.clone(),
                    json!({"type": "serverFail", "description": e.to_string()}),
                );
            }
        }
    }

    if !updated.is_empty() {
        let refs: Vec<&str> = updated.keys().map(|s| s.as_str()).collect();
        let _ = ctx.db.jmap_record_updated_batch("Email", &refs);
    }
    if !destroyed.is_empty() {
        let refs: Vec<&str> = destroyed.iter().map(|s| s.as_str()).collect();
        let _ = ctx.db.jmap_record_destroyed_batch("Email", &refs);
    }

    let new_state = ctx.db.jmap_state_get("Email").unwrap_or(old_state);
    if !updated.is_empty() || !destroyed.is_empty() {
        let mut changed = HashMap::new();
        changed.insert("Email".to_string(), new_state.to_string());
        if mailbox_counts_touched {
            let mailbox_state = ctx.db.jmap_state_bump("Mailbox").unwrap_or(0);
            changed.insert("Mailbox".to_string(), mailbox_state.to_string());
        }
        let _ = ctx
            .broadcaster
            .send(crate::jmap::state::StateChange { changed });
    }

    Ok(json!({
        "accountId": account_id,
        "oldState": old_state.to_string(),
        "newState": new_state.to_string(),
        "created": null,
        "updated": updated,
        "destroyed": destroyed,
        "notCreated": if not_created.is_empty() { Value::Null } else { Value::Object(not_created) },
        "notUpdated": not_updated,
        "notDestroyed": not_destroyed,
    }))
}

fn is_not_found(err: &crate::error::BridgeError) -> bool {
    matches!(err, crate::error::BridgeError::Api(msg) if msg.starts_with("404"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::session::Session;
    use crate::db::{Database, ATTACHMENTS_STORED};
    use tokio::sync::{broadcast, RwLock};
    use uuid::Uuid;

    fn cached(aster_id: &str, folder: &str) -> CachedMessage {
        CachedMessage {
            aster_id: aster_id.to_string(),
            folder: folder.to_string(),
            subject: Some("Hello World".to_string()),
            sender: Some("Alice <alice@example.com>".to_string()),
            recipients: Some("Bob <bob@example.com>, carol@example.com".to_string()),
            date: Some("2026-05-21T10:00:00Z".to_string()),
            size: 128,
            flags: 1,
            body_text: Some("this is the body text here".to_string()),
            raw_headers: Some(json!({"is_html": false, "message_id": "mid-1@test"}).to_string()),
            imap_uid: 1,
            thread_id: Some("thread-1".to_string()),
            attachments_state: 0,
        }
    }

    fn test_ctx() -> (Arc<JmapContext>, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let db = Arc::new(Database::open_with_key(dir.path(), &[9u8; 32]).unwrap());
        db.seed_jmap_mailboxes().unwrap();
        let account = Uuid::new_v4();
        let session = Arc::new(RwLock::new(Session {
            data_kek: None,
            user_id: account,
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
        let ctx = JmapContext::new(session, db, client, tx);
        (ctx, dir)
    }

    fn flatten_parts(part: &Value, out: &mut Vec<Value>) {
        out.push(part.clone());
        for sub in part["subParts"].as_array().into_iter().flatten() {
            flatten_parts(sub, out);
        }
    }

    fn text_values() -> GetOptions {
        GetOptions { fetch_text: true, ..GetOptions::default() }
    }

    fn selecting(props: &[&str]) -> GetOptions {
        GetOptions {
            properties: Some(props.iter().map(|p| p.to_string()).collect()),
            ..GetOptions::default()
        }
    }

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

    fn insert_msg(ctx: &Arc<JmapContext>, m: &CachedMessage) {
        ctx.db
            .upsert_cached_message(
                &m.aster_id,
                &m.folder,
                m.subject.as_deref(),
                m.sender.as_deref(),
                m.recipients.as_deref(),
                m.date.as_deref(),
                m.size,
                m.body_text.as_deref(),
                m.raw_headers.as_deref(),
            )
            .unwrap();
        ctx.db
            .set_message_flags_by_id(&m.aster_id, m.flags)
            .unwrap();
    }

    #[test]
    fn parse_from_none_and_empty() {
        assert_eq!(parse_from(&None), Value::Null);
        assert_eq!(parse_from(&Some("   ".to_string())), Value::Null);
    }

    #[test]
    fn parse_from_named_and_bare() {
        let named = parse_from(&Some("Alice <a@b.com>".to_string()));
        assert_eq!(named, json!([{"name": "Alice", "email": "a@b.com"}]));
        let bare = parse_from(&Some("a@b.com".to_string()));
        assert_eq!(bare, json!([{"name": Value::Null, "email": "a@b.com"}]));
    }

    #[test]
    fn parse_from_quoted_name_stripped() {
        let v = parse_from(&Some("\"Alice B\" <a@b.com>".to_string()));
        assert_eq!(v, json!([{"name": "Alice B", "email": "a@b.com"}]));
    }

    #[test]
    fn parse_address_list_multiple_and_mixed() {
        let v = parse_address_list(&Some("A <a@x.com>, b@y.com".to_string()));
        assert_eq!(
            v,
            json!([
                {"name": "A", "email": "a@x.com"},
                {"name": Value::Null, "email": "b@y.com"}
            ])
        );
    }

    #[test]
    fn meta_addresses_reads_cc_and_reply_to() {
        let meta = json!({"cc": "Carol <carol@example.com>, dan@example.com", "reply_to": "team@example.com"});
        assert_eq!(
            meta_addresses(&meta, "cc"),
            json!([
                {"name": "Carol", "email": "carol@example.com"},
                {"name": Value::Null, "email": "dan@example.com"}
            ])
        );
        assert_eq!(
            meta_addresses(&meta, "reply_to"),
            json!([{"name": Value::Null, "email": "team@example.com"}])
        );
        assert_eq!(meta_addresses(&meta, "bcc"), Value::Null);
    }

    #[test]
    fn parse_address_list_empty_yields_null() {
        assert_eq!(parse_address_list(&None), Value::Null);
        assert_eq!(parse_address_list(&Some(" , , ".to_string())), Value::Null);
    }

    #[test]
    fn preview_collapses_whitespace_and_controls() {
        let p = preview_of(Some("  hello   world  foo  "), false);
        assert_eq!(p, "hello world foo");
        let stripped = preview_of(Some("a\tb\nc"), false);
        assert_eq!(stripped, "a b c");
        assert_eq!(preview_of(Some("one\r\ntwo\r\n\r\nth\u{7}ree"), false), "one two three");
        assert_eq!(preview_of(None, false), "");
        assert_eq!(preview_of(None, true), "");
    }

    #[test]
    fn preview_truncates_to_256() {
        let long = "a ".repeat(400);
        let p = preview_of(Some(&long), false);
        assert!(p.chars().count() <= 256);
    }

    async fn stored_preview(folder: &str, body: Option<&str>, is_html: bool) -> String {
        let (ctx, _d) = test_ctx();
        let mut m = cached("pv1", folder);
        m.body_text = body.map(str::to_string);
        m.raw_headers = Some(json!({"is_html": is_html, "message_id": "pv1@test"}).to_string());
        insert_msg(&ctx, &m);
        let res = ok(get(&ctx, json!({"ids": ["pv1"], "properties": ["subject", "preview"]})).await);
        assert_eq!(res["list"][0]["subject"], json!("Hello World"));
        res["list"][0]["preview"].as_str().unwrap().to_string()
    }

    #[tokio::test]
    async fn email_get_preview_of_a_plain_text_message_is_unchanged() {
        assert_eq!(
            stored_preview("inbox", Some("  Lunch   at noon?  See you there. "), false).await,
            "Lunch at noon? See you there."
        );
        assert_eq!(
            stored_preview("inbox", Some("<b>not markup</b> in a plain message"), false).await,
            "<b>not markup</b> in a plain message"
        );
    }

    #[tokio::test]
    async fn email_get_preview_of_an_html_only_message_is_readable_text() {
        let html = "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"></head><body><p>Hi <b>Sam</b>,</p><p>Your invoice is ready.</p></body></html>";
        assert_eq!(stored_preview("inbox", Some(html), true).await, "Hi Sam, Your invoice is ready.");
    }

    #[tokio::test]
    async fn email_get_preview_of_a_message_stored_from_both_alternatives_is_readable_text() {
        let html = "<html><body><div>Weekly digest</div><div>3 new replies</div></body></html>";
        assert_eq!(stored_preview("inbox", Some(html), true).await, "Weekly digest 3 new replies");
    }

    #[tokio::test]
    async fn email_get_preview_decodes_entities_and_keeps_unicode() {
        let html = "<p>Caf&eacute; &amp; cr&egrave;me &mdash; \u{65e5}\u{672c}\u{8a9e} &#x1F389; &lt;3&nbsp;you</p>";
        assert_eq!(
            stored_preview("inbox", Some(html), true).await,
            "Caf\u{e9} & cr\u{e8}me \u{2014} \u{65e5}\u{672c}\u{8a9e} \u{1F389} <3 you"
        );
    }

    #[tokio::test]
    async fn email_get_preview_leaves_out_metadata_scripts_and_styles() {
        let html = "<html><head><title>Tab title</title><meta name=\"viewport\" content=\"width=device-width\"><style>.x { color: red }</style><script>track('open')</script></head><body><style>p { margin: 0 }</style><p>Only this shows</p><script>alert(1)</script><!-- a comment --></body></html>";
        assert_eq!(stored_preview("inbox", Some(html), true).await, "Only this shows");
    }

    #[tokio::test]
    async fn email_get_preview_finds_the_body_behind_a_long_html_head() {
        let css = ".card { padding: 0 0 0 0; margin: 0; }\n".repeat(300);
        let html = format!(
            "<!DOCTYPE html><html><head><meta charset=\"utf-8\"><style>{}</style></head><body><p>Short and readable.</p></body></html>",
            css
        );
        assert_eq!(stored_preview("inbox", Some(&html), true).await, "Short and readable.");
    }

    #[tokio::test]
    async fn email_get_preview_copes_with_malformed_html() {
        assert_eq!(
            stored_preview("inbox", Some("<p><b>Unclosed <i>tags & a < b <div class=\"cut"), true).await,
            "Unclosed tags & a < b"
        );
    }

    #[tokio::test]
    async fn email_get_preview_of_empty_messages_is_empty() {
        assert_eq!(stored_preview("inbox", None, false).await, "");
        assert_eq!(stored_preview("inbox", Some(""), false).await, "");
        assert_eq!(stored_preview("inbox", Some(""), true).await, "");
        assert_eq!(stored_preview("inbox", Some("<html><head></head><body>&nbsp;</body></html>"), true).await, "");
    }

    #[tokio::test]
    async fn email_get_preview_is_cut_on_character_boundaries() {
        for glyph in ["x", "\u{e9}", "\u{65e5}", "\u{1F389}"] {
            let html = format!("<p>{}</p>", glyph.repeat(500));
            let preview = stored_preview("inbox", Some(&html), true).await;
            assert_eq!(preview.chars().count(), 256, "glyph {:?}", glyph);
            assert!(preview.chars().all(|c| c.to_string() == glyph));
        }
    }

    #[tokio::test]
    async fn email_get_preview_of_an_archived_message_is_corrected_on_read() {
        let (ctx, _d) = test_ctx();
        let html = "<html><head><style>a{}</style></head><body><p>Archived <b>mail</b></p></body></html>";
        let mut m = cached("old1", "archive");
        m.body_text = Some(html.to_string());
        m.raw_headers = Some(json!({"is_html": true}).to_string());
        insert_msg(&ctx, &m);
        let res = ok(get(&ctx, json!({"ids": ["old1"], "properties": ["preview"]})).await);
        assert_eq!(res["list"][0]["preview"], json!("Archived mail"));
        let stored = ctx.db.get_cached_message("old1").unwrap().unwrap();
        assert_eq!(stored.body_text.as_deref(), Some(html));
    }

    #[tokio::test]
    async fn email_get_preview_does_not_change_bodies_attachments_or_structure() {
        let (ctx, _d) = test_ctx();
        let html = "<html><head><style>a{}</style></head><body><p>Hello <b>there</b></p><img src=\"cid:logo@x\"></body></html>";
        let mut m = cached("st1", "inbox");
        m.body_text = Some(html.to_string());
        m.raw_headers = Some(json!({"is_html": true}).to_string());
        insert_msg(&ctx, &m);
        ctx.db
            .replace_message_attachments(
                "st1",
                &[CachedAttachment {
                    seq: 0,
                    name: "report.pdf".to_string(),
                    content_type: "application/pdf".to_string(),
                    content_id: None,
                    is_inline: false,
                    size: 2048,
                    data: vec![b'x'; 16],
                }],
            )
            .unwrap();
        ctx.db.set_attachments_state("st1", ATTACHMENTS_STORED).unwrap();

        let structural = json!({"ids": ["st1"], "fetchTextBodyValues": true, "properties": ["bodyValues", "textBody", "htmlBody", "attachments", "bodyStructure", "hasAttachment", "size"]});
        let before = ok(get(&ctx, structural.clone()).await);
        let with_preview = ok(get(&ctx, json!({"ids": ["st1"], "properties": ["preview"]})).await);
        let after = ok(get(&ctx, structural).await);
        assert_eq!(with_preview["list"][0]["preview"], json!("Hello there"));
        assert_eq!(before, after);
        assert_eq!(after["list"][0]["bodyValues"]["1"]["value"], json!(html));
        assert_eq!(after["list"][0]["htmlBody"][0]["type"], json!("text/html"));
        assert_eq!(after["list"][0]["attachments"][0]["name"], json!("report.pdf"));
        assert_eq!(after["list"][0]["bodyStructure"]["type"], json!("multipart/mixed"));
        let stored = ctx.db.get_cached_message("st1").unwrap().unwrap();
        assert_eq!(stored.body_text.as_deref(), Some(html));
    }

    #[test]
    fn serialize_email_full_shape() {
        let m = cached("e1", "inbox");
        let mut label_to_id = HashMap::new();
        label_to_id.insert("inbox".to_string(), "mbx_inbox".to_string());
        let v = serialize_email(&m, &label_to_id, &GetOptions::default(), &[], &[]);
        assert_eq!(v.get("id"), Some(&json!("e1")));
        assert_eq!(v.get("blobId"), Some(&json!("e1")));
        assert_eq!(v.get("threadId"), Some(&json!("thread-1")));
        assert_eq!(v.get("subject"), Some(&json!("Hello World")));
        assert_eq!(
            v.pointer("/mailboxIds/mbx_inbox"),
            Some(&json!(true))
        );
        assert_eq!(v.pointer("/keywords/$seen"), Some(&json!(true)));
    }

    fn photo_part(seq: i64, cid: &str) -> CachedAttachment {
        CachedAttachment {
            seq,
            name: format!("IMG_{}.jpeg", seq),
            content_type: "image/jpeg".to_string(),
            content_id: Some(cid.to_string()),
            is_inline: true,
            size: 10,
            data: vec![0; 10],
        }
    }

    #[test]
    fn serialize_email_calls_a_photo_inline_only_when_the_body_points_at_it() {
        let mut m = cached("e5", "inbox");
        m.body_text = Some("<p>see</p><img src=\"cid:shown@x\">".to_string());
        m.raw_headers = Some(json!({"is_html": true}).to_string());
        let parts = [photo_part(0, "<shown@x>"), photo_part(1, "<never-mentioned@x>")];
        let v = serialize_email(&m, &HashMap::new(), &selecting(&["bodyStructure"]), &parts, &[]);
        let mut sub_parts = Vec::new();
        flatten_parts(&v["bodyStructure"], &mut sub_parts);
        let disposition = |name: &str| {
            sub_parts
                .iter()
                .find(|p| p["name"] == json!(name))
                .map(|p| p["disposition"].clone())
                .unwrap()
        };
        assert_eq!(disposition("IMG_0.jpeg"), json!("inline"));
        assert_eq!(disposition("IMG_1.jpeg"), json!("attachment"));
    }

    #[test]
    fn serialize_email_lists_every_photo_as_an_attachment_when_the_body_has_no_references() {
        let mut m = cached("e6", "inbox");
        m.body_text = Some("<div>On Fri, someone wrote:</div>".to_string());
        m.raw_headers = Some(json!({"is_html": true}).to_string());
        let parts = [photo_part(0, "<a@x>"), photo_part(1, "<b@x>")];
        let v = serialize_email(&m, &HashMap::new(), &selecting(&["bodyStructure"]), &parts, &[]);
        let mut sub_parts = Vec::new();
        flatten_parts(&v["bodyStructure"], &mut sub_parts);
        let named: Vec<_> = sub_parts.iter().filter(|p| !p["name"].is_null()).collect();
        assert_eq!(named.len(), 2);
        assert!(named.iter().all(|p| p["disposition"] == json!("attachment")));
    }

    #[test]
    fn plain_text_and_sender_notices_keep_photos_available_as_attachments() {
        let mut m = cached("photo", "inbox");
        m.body_text = Some(r#"<img src="cid:shown@x">"#.to_string());
        let parts = [photo_part(0, "<shown@x>")];
        for meta in [json!({"is_html": false}), json!({"is_html": true, "sender_unverified": true})] {
            m.raw_headers = Some(meta.to_string());
            let v = serialize_email(&m, &HashMap::new(), &text_values(), &parts, &[]);
            assert_eq!(v["attachments"][0]["disposition"], "attachment");
            assert_eq!(v["textBody"][0]["type"], "text/plain");
        }
    }

    #[test]
    fn serialize_email_lists_the_messages_it_answers() {
        let mut m = cached("e3", "inbox");
        m.raw_headers = Some(
            json!({
                "message_id": "<c@x.test>",
                "in_reply_to": "<b@x.test>",
                "references": "<a@x.test> <b@x.test>",
            })
            .to_string(),
        );
        let v = serialize_email(&m, &HashMap::new(), &GetOptions::default(), &[], &[]);
        assert_eq!(v.get("inReplyTo"), Some(&json!(["b@x.test"])));
        assert_eq!(v.get("references"), Some(&json!(["a@x.test", "b@x.test"])));
    }

    #[test]
    fn serialize_email_has_no_reply_ids_for_a_message_that_answers_nothing() {
        let m = cached("e4", "inbox");
        let v = serialize_email(&m, &HashMap::new(), &GetOptions::default(), &[], &[]);
        assert_eq!(v.get("inReplyTo"), Some(&Value::Null));
        assert_eq!(v.get("references"), Some(&Value::Null));
    }

    #[test]
    fn serialize_email_threadid_falls_back_to_id() {
        let mut m = cached("e2", "inbox");
        m.thread_id = None;
        let v = serialize_email(&m, &HashMap::new(), &GetOptions::default(), &[], &[]);
        assert_eq!(v.get("threadId"), Some(&json!("e2")));
    }

    #[test]
    fn serialize_email_property_selection() {
        let m = cached("e3", "inbox");
        let v = serialize_email(&m, &HashMap::new(), &selecting(&["subject"]), &[], &[]);
        let obj = v.as_object().unwrap();
        assert!(obj.contains_key("id"));
        assert!(obj.contains_key("subject"));
        assert!(!obj.contains_key("preview"));
        assert!(!obj.contains_key("from"));
    }

    #[test]
    fn serialize_email_keywords_from_flags() {
        let mut m = cached("e4", "inbox");
        m.flags = 1 | 4 | 16;
        let v = serialize_email(&m, &HashMap::new(), &GetOptions::default(), &[], &[]);
        assert_eq!(v.pointer("/keywords/$seen"), Some(&json!(true)));
        assert_eq!(v.pointer("/keywords/$flagged"), Some(&json!(true)));
        assert_eq!(v.pointer("/keywords/$draft"), Some(&json!(true)));
        assert_eq!(v.pointer("/keywords/$answered"), None);
    }

    #[test]
    fn serialize_email_html_body_when_html() {
        let mut m = cached("e5", "inbox");
        m.raw_headers = Some(json!({"is_html": true}).to_string());
        let v = serialize_email(&m, &HashMap::new(), &GetOptions::default(), &[], &[]);
        assert_eq!(v["htmlBody"][0]["type"], "text/html");
        assert_eq!(v["textBody"], v["htmlBody"]);
    }

    #[test]
    fn serialize_email_reports_attachments_when_the_envelope_had_them() {
        let mut m = cached("e5a", "inbox");
        m.raw_headers = Some(json!({"is_html": false, "attachment_count": 2}).to_string());
        let v = serialize_email(&m, &HashMap::new(), &GetOptions::default(), &[], &[]);
        assert_eq!(v.get("hasAttachment"), Some(&json!(true)));
    }

    #[test]
    fn serialize_email_reports_no_attachments_when_there_are_none() {
        let mut m = cached("e5b", "inbox");
        m.raw_headers = Some(json!({"is_html": false, "attachment_count": 0}).to_string());
        assert_eq!(
            serialize_email(&m, &HashMap::new(), &GetOptions::default(), &[], &[]).get("hasAttachment"),
            Some(&json!(false))
        );
        let legacy = cached("e5c", "inbox");
        assert_eq!(
            serialize_email(&legacy, &HashMap::new(), &GetOptions::default(), &[], &[]).get("hasAttachment"),
            Some(&json!(false))
        );
    }

    #[test]
    fn serialize_email_fetch_text_populates_body_values() {
        let m = cached("e6", "inbox");
        let v = serialize_email(&m, &HashMap::new(), &text_values(), &[], &[]);
        assert_eq!(
            v.pointer("/bodyValues/1/value"),
            Some(&json!("this is the body text here"))
        );
    }

    #[test]
    fn body_notice_precedes_content_in_values_and_preview() {
        let mut m = cached("e9", "inbox");
        m.raw_headers = Some(json!({"is_html": true, "sender_unverified": true}).to_string());
        m.body_text = Some("<p>hello</p>".to_string());
        let v = serialize_email(&m, &HashMap::new(), &text_values(), &[], &[]);
        let value = v.pointer("/bodyValues/1/value").unwrap().as_str().unwrap();
        assert!(value.starts_with(crate::message_render::SENDER_UNVERIFIED_NOTE));
        assert!(value.contains("hello"));
        assert_eq!(v["textBody"][0]["type"], "text/plain");
        assert_eq!(v["htmlBody"][0]["type"], "text/plain");
        assert_eq!(
            v["textBody"][0]["size"],
            crate::message_render::SENDER_UNVERIFIED_NOTE.len() + 4 + "hello".len()
        );
        assert!(v["preview"].as_str().unwrap().starts_with("[Aster Bridge"));
        let field = "header:X-Aster-Sender-Verified:asText";
        let props = selecting(&[field]);
        let marked = serialize_email(&m, &HashMap::new(), &props, &[], &[]);
        assert_eq!(marked[field], "no");
        m.raw_headers = None;
        let ordinary = serialize_email(&m, &HashMap::new(), &props, &[], &[]);
        assert_eq!(ordinary.get(field), Some(&Value::Null));
    }

    #[test]
    fn serialize_email_marks_unverified_sender_in_body_values() {
        let mut m = cached("e7", "inbox");
        m.raw_headers = Some(json!({"is_html": false, "sender_unverified": true}).to_string());
        let v = serialize_email(&m, &HashMap::new(), &text_values(), &[], &[]);
        let value = v.pointer("/bodyValues/1/value").and_then(|v| v.as_str()).unwrap();
        assert!(value.starts_with(crate::message_render::SENDER_UNVERIFIED_NOTE));
        assert!(value.ends_with("\n\nthis is the body text here"));
        assert!(!value.contains('\r'));
    }

    #[test]
    fn serialize_email_marks_a_message_stored_without_encryption() {
        let mut m = cached("e8", "inbox");
        m.raw_headers = Some(json!({"is_html": false, "not_end_to_end_encrypted": true}).to_string());
        let v = serialize_email(&m, &HashMap::new(), &text_values(), &[], &[]);
        let value = v.pointer("/bodyValues/1/value").and_then(|v| v.as_str()).unwrap();
        assert!(value.starts_with(crate::message_render::NOT_END_TO_END_ENCRYPTED_NOTE));
        assert!(value.ends_with("\n\nthis is the body text here"));
        assert!(!value.contains('\r'));
    }

    #[tokio::test]
    async fn get_returns_found_and_not_found() {
        let (ctx, _d) = test_ctx();
        insert_msg(&ctx, &cached("g1", "inbox"));
        let args = json!({"ids": ["g1", "missing"]});
        let res = ok(get(&ctx, args).await);
        assert_eq!(res["list"].as_array().unwrap().len(), 1);
        assert_eq!(res["notFound"], json!(["missing"]));
        assert_eq!(res["list"][0]["id"], json!("g1"));
    }

    #[tokio::test]
    async fn get_gives_replies_the_same_thread_id_as_their_original() {
        let (ctx, _d) = test_ctx();
        let mut reply = cached("e-reply", "inbox");
        reply.thread_id = None;
        reply.raw_headers = Some(
            json!({
                "message_id": "<pr-9/c1@github.com>",
                "in_reply_to": "<pr-9@github.com>",
                "references": "<pr-9@github.com>",
            })
            .to_string(),
        );
        let mut original = cached("e-orig", "inbox");
        original.thread_id = None;
        original.raw_headers = Some(json!({"message_id": "<pr-9@github.com>"}).to_string());
        let mut alone = cached("e-alone", "inbox");
        alone.thread_id = None;
        alone.raw_headers = Some(json!({"is_html": false}).to_string());
        insert_msg(&ctx, &reply);
        insert_msg(&ctx, &original);
        insert_msg(&ctx, &alone);

        let res = ok(get(&ctx, json!({"ids": ["e-reply", "e-orig", "e-alone"], "properties": ["threadId"]})).await);
        let thread = |id: &str| {
            res["list"]
                .as_array()
                .unwrap()
                .iter()
                .find(|e| e["id"] == json!(id))
                .map(|e| e["threadId"].clone())
                .unwrap()
        };
        assert_eq!(thread("e-reply"), thread("e-orig"));
        assert_eq!(thread("e-orig"), json!("e-reply"));
        assert_eq!(thread("e-alone"), json!("e-alone"));
    }

    async fn get_one_by_one(ctx: &Arc<JmapContext>, args: Value) -> Value {
        let mut res = ok(get(ctx, args.clone()).await);
        let options = parse_get_args(&args).unwrap().1;
        let label_to_id = store::label_to_mailbox_id_map(&ctx.db);
        let mut list = Vec::new();
        let mut not_found = Vec::new();
        let mut seen = std::collections::HashSet::new();
        for id in args["ids"].as_array().unwrap().iter().map(|v| v.as_str().unwrap()).filter(|id| seen.insert(*id)) {
            match ctx.db.get_cached_message(id) {
                Ok(Some(m)) => {
                    let attachments = if m.attachments_state == ATTACHMENTS_STORED {
                        ctx.db.get_message_attachment_meta(&m.aster_id).unwrap_or_default()
                    } else {
                        Vec::new()
                    };
                    let stored_keywords = ctx.db.message_keywords(&m.aster_id).unwrap_or_default();
                    list.push(serialize_email(&m, &label_to_id, &options, &attachments, &stored_keywords))
                }
                _ => not_found.push(json!(id)),
            }
        }
        res["list"] = Value::Array(list);
        res["notFound"] = Value::Array(not_found);
        res
    }

    #[tokio::test]
    async fn get_batched_matches_one_by_one() {
        let (ctx, _d) = test_ctx();
        insert_msg(&ctx, &cached("b1", "inbox"));

        let mut html = cached("b2", "sent");
        html.raw_headers = Some(json!({"is_html": true, "message_id": "mid-2@test", "attachment_count": 2}).to_string());
        html.body_text = Some("<p>see the attached files</p>".to_string());
        insert_msg(&ctx, &html);
        let att = |seq: i64, name: &str, cid: Option<&str>, inline: bool| CachedAttachment {
            seq,
            name: name.to_string(),
            content_type: "application/pdf".to_string(),
            content_id: cid.map(str::to_string),
            is_inline: inline,
            size: 2048 * (seq + 1),
            data: vec![b'x'; 16],
        };
        ctx.db
            .replace_message_attachments("b2", &[att(0, "report.pdf", None, false), att(1, "logo.png", Some("<logo@x>"), true)])
            .unwrap();
        ctx.db.set_attachments_state("b2", ATTACHMENTS_STORED).unwrap();

        let mut no_body = cached("b3", "inbox");
        no_body.body_text = None;
        no_body.thread_id = None;
        insert_msg(&ctx, &no_body);
        ctx.db.set_attachments_state("b3", ATTACHMENTS_STORED).unwrap();

        let ids = json!(["b2", "missing", "b1", "b3", "b2"]);
        let cases = [
            json!({"ids": ids}),
            json!({"ids": ids, "properties": ["subject", "size", "receivedAt"]}),
            json!({"ids": ids, "properties": ["size", "attachments", "hasAttachment"]}),
            json!({"ids": ids, "properties": ["preview"]}),
            json!({"ids": ids, "properties": ["bodyValues"]}),
            json!({"ids": ids, "properties": ["textBody", "htmlBody", "bodyStructure"]}),
            json!({"ids": ids, "properties": ["subject"], "fetchTextBodyValues": true}),
            json!({"ids": ids, "properties": []}),
        ];
        for args in cases {
            let batched = ok(get(&ctx, args.clone()).await);
            let one_by_one = get_one_by_one(&ctx, args.clone()).await;
            assert_eq!(
                serde_json::to_string(&batched).unwrap(),
                serde_json::to_string(&one_by_one).unwrap(),
                "args: {}",
                args
            );
        }
    }

    #[tokio::test]
    async fn get_gives_the_structure_of_photos_the_body_never_mentions_as_attachments() {
        let (ctx, _d) = test_ctx();
        let mut m = cached("s1", "inbox");
        m.raw_headers = Some(json!({"is_html": true, "attachment_count": 2}).to_string());
        m.body_text = Some("<p>photos below</p><img src=\"cid:shown@x\">".to_string());
        insert_msg(&ctx, &m);
        let photo = |seq: i64, name: &str, cid: &str| CachedAttachment {
            seq,
            name: name.to_string(),
            content_type: "image/jpeg".to_string(),
            content_id: Some(cid.to_string()),
            is_inline: true,
            size: 16,
            data: vec![b'x'; 16],
        };
        ctx.db
            .replace_message_attachments("s1", &[photo(0, "shown.jpeg", "<shown@x>"), photo(1, "extra.jpeg", "<never@x>")])
            .unwrap();
        ctx.db.set_attachments_state("s1", ATTACHMENTS_STORED).unwrap();
        for properties in [json!(["bodyStructure"]), json!(["attachments"]), json!(["bodyStructure", "hasAttachment"])] {
            let res = ok(get(&ctx, json!({"ids": ["s1"], "properties": properties})).await);
            let mut parts = Vec::new();
            match res["list"][0].get("bodyStructure") {
                Some(structure) => flatten_parts(structure, &mut parts),
                None => parts = res["list"][0]["attachments"].as_array().cloned().unwrap_or_default(),
            }
            let disposition = |name: &str| parts.iter().find(|p| p["name"] == json!(name)).map(|p| p["disposition"].clone());
            assert_eq!(disposition("shown.jpeg"), Some(json!("inline")), "{}", properties);
            assert_eq!(disposition("extra.jpeg"), Some(json!("attachment")), "{}", properties);
        }
    }

    #[tokio::test]
    async fn get_null_ids_lists_all() {
        let (ctx, _d) = test_ctx();
        insert_msg(&ctx, &cached("g2", "inbox"));
        insert_msg(&ctx, &cached("g3", "sent"));
        let res = ok(get(&ctx, json!({"ids": Value::Null})).await);
        assert_eq!(res["list"].as_array().unwrap().len(), 2);
    }

    #[tokio::test]
    async fn get_rejects_too_many_ids() {
        let (ctx, _d) = test_ctx();
        let ids: Vec<String> = (0..501).map(|i| format!("id-{}", i)).collect();
        let err = err_kind(get(&ctx, json!({"ids": ids})).await);
        assert_eq!(err, "requestTooLarge");
    }

    #[tokio::test]
    async fn get_wrong_account_rejected() {
        let (ctx, _d) = test_ctx();
        let err = err_kind(get(&ctx, json!({"accountId": "nope", "ids": []})).await);
        assert_eq!(err, "accountNotFound");
    }

    #[tokio::test]
    async fn query_filters_by_mailbox() {
        let (ctx, _d) = test_ctx();
        insert_msg(&ctx, &cached("q1", "inbox"));
        insert_msg(&ctx, &cached("q2", "sent"));
        let res = ok(query(&ctx, json!({"filter": {"inMailbox": "mbx_inbox"}})).await);
        assert_eq!(res["ids"], json!(["q1"]));
        assert_eq!(res["total"], json!(1));
    }

    #[tokio::test]
    async fn query_unknown_filter_field_rejected() {
        let (ctx, _d) = test_ctx();
        let err = err_kind(query(&ctx, json!({"filter": {"bogus": "x"}})).await);
        assert_eq!(err, "unsupportedFilter");
    }

    #[tokio::test]
    async fn query_empty_when_no_messages() {
        let (ctx, _d) = test_ctx();
        let res = ok(query(&ctx, json!({})).await);
        assert_eq!(res["ids"], json!([]));
        assert_eq!(res["total"], json!(0));
    }

    #[tokio::test]
    async fn query_size_filter() {
        let (ctx, _d) = test_ctx();
        let mut small = cached("small", "inbox");
        small.size = 10;
        let mut big = cached("big", "inbox");
        big.body_text = Some("x".repeat(1000));
        big.size = 1000;
        insert_msg(&ctx, &small);
        insert_msg(&ctx, &big);
        let res = ok(query(&ctx, json!({"filter": {"minSize": 500}})).await);
        assert_eq!(res["ids"], json!(["big"]));
    }

    #[tokio::test]
    async fn query_negative_position_counts_from_the_end() {
        let (ctx, _d) = test_ctx();
        for (id, day) in [("p1", "01"), ("p2", "02"), ("p3", "03")] {
            let mut m = cached(id, "inbox");
            m.date = Some(format!("2026-05-{}T10:00:00Z", day));
            insert_msg(&ctx, &m);
        }
        let res = ok(query(&ctx, json!({"position": -2})).await);
        assert_eq!(res["position"], json!(1));
        assert_eq!(res["ids"], json!(["p2", "p1"]));
        let res = ok(query(&ctx, json!({"position": -10})).await);
        assert_eq!(res["position"], json!(0));
        assert_eq!(res["ids"].as_array().unwrap().len(), 3);
    }

    #[tokio::test]
    async fn query_anchor_overrides_position() {
        let (ctx, _d) = test_ctx();
        for (id, day) in [("a1", "01"), ("a2", "02"), ("a3", "03")] {
            let mut m = cached(id, "inbox");
            m.date = Some(format!("2026-05-{}T10:00:00Z", day));
            insert_msg(&ctx, &m);
        }
        let res = ok(query(&ctx, json!({"anchor": "a2", "anchorOffset": -1, "position": 2})).await);
        assert_eq!(res["position"], json!(0));
        assert_eq!(res["ids"], json!(["a3", "a2", "a1"]));
        let res = ok(query(&ctx, json!({"anchor": "a2", "anchorOffset": 1})).await);
        assert_eq!(res["ids"], json!(["a1"]));
        let err = err_kind(query(&ctx, json!({"anchor": "missing"})).await);
        assert_eq!(err, "anchorNotFound");
    }

    #[tokio::test]
    async fn query_negative_limit_is_invalid() {
        let (ctx, _d) = test_ctx();
        let err = err_kind(query(&ctx, json!({"limit": -1})).await);
        assert_eq!(err, "invalidArguments");
    }

    #[test]
    fn validate_filter_walks_conditions() {
        let f = json!({"operator": "AND", "conditions": [{"subject": "x"}, {"weird": 1}]});
        assert_eq!(validate_filter(&f, 0).unwrap_err().kind, "unsupportedFilter");
        let ok = json!({"operator": "AND", "conditions": [{"subject": "x"}]});
        assert!(validate_filter(&ok, 0).is_ok());
    }

    #[test]
    fn validate_filter_refuses_malformed_filters() {
        for bad in [
            json!("subject"),
            json!({"operator": "XOR", "conditions": []}),
            json!({"operator": "AND"}),
            json!({"operator": "AND", "conditions": {"subject": "x"}}),
            json!({"minSize": "10"}),
            json!({"hasAttachment": "yes"}),
            json!({"inMailboxOtherThan": "mbx_inbox"}),
            json!({"hasKeyword": 5}),
            json!({"header": []}),
            json!({"header": ["a", "b", "c"]}),
            json!({"header": [1]}),
        ] {
            assert_eq!(
                validate_filter(&bad, 0).unwrap_err().kind,
                "invalidArguments",
                "{}",
                bad
            );
        }
    }

    #[test]
    fn validate_filter_refuses_filters_nested_too_deeply() {
        let mut f = json!({"subject": "x"});
        for _ in 0..=MAX_FILTER_DEPTH {
            f = json!({"operator": "NOT", "conditions": [f]});
        }
        assert_eq!(validate_filter(&f, 0).unwrap_err().kind, "unsupportedFilter");
    }

    #[test]
    fn sanitize_fts_term_quotes_tokens() {
        assert_eq!(sanitize_fts_term("hello world"), "\"hello\" \"world\"");
        assert_eq!(sanitize_fts_term("  "), "");
        assert_eq!(sanitize_fts_term("a@b.com"), "\"a@b.com\"");
    }

    #[test]
    fn sanitize_fts_term_drops_punctuation_only() {
        assert_eq!(sanitize_fts_term("!!! ???"), "");
    }

    #[test]
    fn advertised_sort_properties_are_honoured_and_unknown_ones_are_not() {
        for property in QUERY_SORT_PROPERTIES {
            assert!(sort_is_honoured(property), "{} is advertised but ignored", property);
        }
        assert!(!sort_is_honoured("bogus"));
    }

    #[test]
    fn build_sort_default_and_custom() {
        let mut params = Vec::new();
        assert_eq!(build_sort(None, &mut params).unwrap(), " ORDER BY julianday(m.date) DESC");
        let asc = build_sort(
            Some(&json!([{"property": "subject", "isAscending": true}])),
            &mut params,
        )
        .unwrap();
        assert_eq!(asc, " ORDER BY m.subject COLLATE NOCASE ASC");
        assert!(params.is_empty());
    }

    #[test]
    fn build_sort_refuses_what_it_cannot_do() {
        let mut params = Vec::new();
        let unknown = build_sort(Some(&json!([{"property": "bogus"}])), &mut params).unwrap_err();
        assert_eq!(unknown.kind, "unsupportedSort");
        let collation = build_sort(
            Some(&json!([{"property": "subject", "collation": "i;unicode-casemap"}])),
            &mut params,
        )
        .unwrap_err();
        assert_eq!(collation.kind, "unsupportedSort");
        let no_keyword = build_sort(Some(&json!([{"property": "hasKeyword"}])), &mut params).unwrap_err();
        assert_eq!(no_keyword.kind, "invalidArguments");
        let bad_direction = build_sort(
            Some(&json!([{"property": "size", "isAscending": "no"}])),
            &mut params,
        )
        .unwrap_err();
        assert_eq!(bad_direction.kind, "invalidArguments");
        let not_a_list = build_sort(Some(&json!({"property": "size"})), &mut params).unwrap_err();
        assert_eq!(not_a_list.kind, "invalidArguments");
    }

    fn query_ids(res: &Value) -> Vec<String> {
        res["ids"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap().to_string())
            .collect()
    }

    fn sorted_ids(res: &Value) -> Vec<String> {
        let mut ids = query_ids(res);
        ids.sort();
        ids
    }

    fn insert_in_thread(ctx: &Arc<JmapContext>, id: &str, thread: &str, flags: i64, day: u32) {
        let mut m = cached(id, "inbox");
        m.thread_id = Some(thread.to_string());
        m.flags = flags;
        m.date = Some(format!("2026-05-{:02}T10:00:00Z", day));
        insert_msg(ctx, &m);
        ctx.db
            .with_conn(|conn| {
                conn.execute(
                    "UPDATE message_cache SET thread_id = ?2 WHERE aster_id = ?1",
                    rusqlite::params![id, thread],
                )
            })
            .unwrap();
    }

    #[tokio::test]
    async fn query_filters_by_keyword() {
        let (ctx, _d) = test_ctx();
        insert_in_thread(&ctx, "starred", "t1", 1 | 4, 1);
        insert_in_thread(&ctx, "unread", "t2", 0, 2);
        insert_in_thread(&ctx, "read", "t3", 1, 3);

        let res = ok(query(&ctx, json!({"filter": {"hasKeyword": "$flagged"}})).await);
        assert_eq!(query_ids(&res), vec!["starred"]);
        assert_eq!(res["total"], json!(1));

        let res = ok(query(&ctx, json!({"filter": {"hasKeyword": "$seen"}})).await);
        assert_eq!(sorted_ids(&res), vec!["read", "starred"]);

        let res = ok(query(&ctx, json!({"filter": {"notKeyword": "$seen"}})).await);
        assert_eq!(query_ids(&res), vec!["unread"]);

        let res = ok(query(&ctx, json!({"filter": {"hasKeyword": "$Flagged"}})).await);
        assert_eq!(query_ids(&res), vec!["starred"]);

        let res = ok(query(
            &ctx,
            json!({"filter": {"operator": "AND", "conditions": [
                {"hasKeyword": "$seen"}, {"notKeyword": "$flagged"}
            ]}}),
        )
        .await);
        assert_eq!(query_ids(&res), vec!["read"]);
    }

    #[tokio::test]
    async fn query_filters_by_stored_and_tag_keywords() {
        let (ctx, _d) = test_ctx();
        insert_in_thread(&ctx, "stored", "t1", 0, 1);
        insert_in_thread(&ctx, "tagged", "t2", 0, 2);
        insert_in_thread(&ctx, "plain", "t3", 0, 3);
        ctx.db.set_message_keywords("stored", &["receipts".to_string()]).unwrap();
        ctx.db
            .with_conn(|conn| {
                conn.execute(
                    "INSERT INTO custom_tag (tag_token, server_id, name, keyword) VALUES ('tok', 'srv', 'Receipts', 'receipts')",
                    [],
                )?;
                conn.execute("INSERT INTO message_tag (aster_id, tag_token) VALUES ('tagged', 'tok')", [])
            })
            .unwrap();

        let res = ok(query(&ctx, json!({"filter": {"hasKeyword": "receipts"}})).await);
        assert_eq!(sorted_ids(&res), vec!["stored", "tagged"]);
        let res = ok(query(&ctx, json!({"filter": {"notKeyword": "receipts"}})).await);
        assert_eq!(query_ids(&res), vec!["plain"]);
    }

    #[tokio::test]
    async fn query_filters_by_keywords_across_a_thread() {
        let (ctx, _d) = test_ctx();
        insert_in_thread(&ctx, "mixed-a", "mixed", 4, 1);
        insert_in_thread(&ctx, "mixed-b", "mixed", 0, 2);
        insert_in_thread(&ctx, "all-a", "all", 4, 3);
        insert_in_thread(&ctx, "all-b", "all", 4, 4);
        insert_in_thread(&ctx, "none", "none", 0, 5);

        let res = ok(query(&ctx, json!({"filter": {"someInThreadHaveKeyword": "$flagged"}})).await);
        assert_eq!(sorted_ids(&res), vec!["all-a", "all-b", "mixed-a", "mixed-b"]);
        let res = ok(query(&ctx, json!({"filter": {"allInThreadHaveKeyword": "$flagged"}})).await);
        assert_eq!(sorted_ids(&res), vec!["all-a", "all-b"]);
        let res = ok(query(&ctx, json!({"filter": {"noneInThreadHaveKeyword": "$flagged"}})).await);
        assert_eq!(query_ids(&res), vec!["none"]);
    }

    #[tokio::test]
    async fn query_filters_by_attachment() {
        let (ctx, _d) = test_ctx();
        let mut with = cached("with", "inbox");
        with.raw_headers = Some(json!({"attachment_count": 2}).to_string());
        let mut without = cached("without", "inbox");
        without.raw_headers = Some(json!({"attachment_count": 0}).to_string());
        let mut broken = cached("broken", "inbox");
        broken.raw_headers = Some("not json".to_string());
        let mut stored = cached("stored", "inbox");
        stored.raw_headers = Some(json!({}).to_string());
        for m in [&with, &without, &broken, &stored] {
            insert_msg(&ctx, m);
        }
        ctx.db
            .with_conn(|conn| {
                conn.execute(
                    "INSERT INTO message_attachment (aster_id, seq, name, content_type, is_inline, size, data) VALUES ('stored', 0, 'a.pdf', 'application/pdf', 0, 1, x'00')",
                    [],
                )
            })
            .unwrap();

        let res = ok(query(&ctx, json!({"filter": {"hasAttachment": true}})).await);
        assert_eq!(sorted_ids(&res), vec!["stored", "with"]);
        let res = ok(query(&ctx, json!({"filter": {"hasAttachment": false}})).await);
        assert_eq!(sorted_ids(&res), vec!["broken", "without"]);
    }

    #[tokio::test]
    async fn query_filters_by_cc_bcc_and_headers() {
        let (ctx, _d) = test_ctx();
        let mut copied = cached("copied", "inbox");
        copied.raw_headers = Some(
            json!({
                "message_id": "<copied@example.com>",
                "in_reply_to": "<parent@example.com>",
                "cc": "Dana Ross <dana@example.com>",
                "bcc": "audit@example.com",
            })
            .to_string(),
        );
        let mut plain = cached("plain", "inbox");
        plain.raw_headers = Some(json!({"message_id": "<plain@example.com>"}).to_string());
        insert_msg(&ctx, &copied);
        insert_msg(&ctx, &plain);

        let ids = |filter: Value| {
            let ctx = ctx.clone();
            async move { sorted_ids(&ok(query(&ctx, json!({"filter": filter})).await)) }
        };
        assert_eq!(ids(json!({"cc": "DANA"})).await, vec!["copied"]);
        assert_eq!(ids(json!({"cc": "dana ross"})).await, vec!["copied"]);
        assert_eq!(ids(json!({"cc": "audit"})).await, Vec::<String>::new());
        assert_eq!(ids(json!({"bcc": "audit@example.com"})).await, vec!["copied"]);
        assert_eq!(ids(json!({"header": ["Message-ID", "plain@example.com"]})).await, vec!["plain"]);
        assert_eq!(ids(json!({"header": ["In-Reply-To"]})).await, vec!["copied"]);
        assert_eq!(
            ids(json!({"header": ["in-reply-to", "parent@example.com"]})).await,
            vec!["copied"]
        );
        assert_eq!(
            err_kind(query(&ctx, json!({"filter": {"header": ["X-Spam-Score"]}})).await),
            "unsupportedFilter"
        );
    }

    #[tokio::test]
    async fn query_matches_message_ids_with_or_without_brackets() {
        let (ctx, _d) = test_ctx();
        let mut bare = cached("bare", "inbox");
        bare.raw_headers = Some(json!({"in_reply_to": "top@x.test", "references": "top@x.test mid@x.test"}).to_string());
        let mut angled = cached("angled", "inbox");
        angled.raw_headers = Some(
            json!({"message_id": "<def@x.test>", "in_reply_to": "<top@x.test>", "references": "<top@x.test> <mid@x.test>"})
                .to_string(),
        );
        let mut other = cached("other", "inbox");
        other.raw_headers = Some(json!({"is_html": false}).to_string());
        for m in [&bare, &angled, &other] {
            insert_msg(&ctx, m);
        }
        ctx.db.update_message_thread_and_msgid("bare", None, Some("abc@x.test")).unwrap();

        for (name, value, expected) in [
            ("Message-ID", "<abc@x.test>", vec!["bare"]),
            ("Message-ID", "abc@x.test", vec!["bare"]),
            ("Message-ID", "<def@x.test>", vec!["angled"]),
            ("Message-ID", "def@x.test", vec!["angled"]),
            ("Message-ID", "<>", vec!["angled", "bare"]),
            ("In-Reply-To", "<top@x.test>", vec!["angled", "bare"]),
            ("References", "<top@x.test> <mid@x.test>", vec!["angled", "bare"]),
            ("References", "<none@x.test>", vec![]),
        ] {
            let res = ok(query(&ctx, json!({"filter": {"header": [name, value]}})).await);
            assert_eq!(sorted_ids(&res), expected, "{} {}", name, value);
        }
    }

    #[tokio::test]
    async fn query_matches_names_with_accented_letters() {
        let (ctx, _d) = test_ctx();
        let mut named = cached("named", "inbox");
        named.sender = Some("\u{c9}mile Roux <emile@example.com>".to_string());
        named.raw_headers = Some(
            json!({"cc": "\u{c9}mile Roux <emile@example.com>", "bcc": "\u{c9}mile Roux <emile@example.com>"}).to_string(),
        );
        insert_msg(&ctx, &named);
        insert_msg(&ctx, &cached("plain", "inbox"));

        for filter in [
            json!({"cc": "\u{c9}mile"}),
            json!({"cc": "\u{c9}MILE roux"}),
            json!({"bcc": "\u{c9}mile"}),
            json!({"header": ["From", "\u{c9}mile"]}),
        ] {
            let res = ok(query(&ctx, json!({"filter": filter})).await);
            assert_eq!(sorted_ids(&res), vec!["named"], "{}", filter);
        }
    }

    #[tokio::test]
    async fn query_with_blank_header_text_finds_messages_that_have_the_header() {
        let (ctx, _d) = test_ctx();
        let mut copied = cached("copied", "inbox");
        copied.raw_headers = Some(json!({"cc": "dana@example.com", "bcc": "eli@example.com"}).to_string());
        insert_msg(&ctx, &copied);
        insert_msg(&ctx, &cached("plain", "inbox"));

        for filter in [
            json!({"cc": ""}),
            json!({"cc": "  "}),
            json!({"bcc": ""}),
            json!({"header": ["Cc"]}),
            json!({"header": ["Cc", ""]}),
            json!({"header": ["Bcc", " "]}),
        ] {
            let res = ok(query(&ctx, json!({"filter": filter})).await);
            assert_eq!(sorted_ids(&res), vec!["copied"], "{}", filter);
        }
    }

    #[tokio::test]
    async fn query_max_size_is_exclusive() {
        let (ctx, _d) = test_ctx();
        for (id, size) in [("ten", 10), ("twenty", 20), ("thirty", 30)] {
            let mut m = cached(id, "inbox");
            m.body_text = Some("x".repeat(size));
            m.size = size as i64;
            insert_msg(&ctx, &m);
        }
        let res = ok(query(&ctx, json!({"filter": {"maxSize": 20}})).await);
        assert_eq!(query_ids(&res), vec!["ten"]);
        let res = ok(query(&ctx, json!({"filter": {"minSize": 20}})).await);
        assert_eq!(sorted_ids(&res), vec!["thirty", "twenty"]);
    }

    #[tokio::test]
    async fn query_accepts_a_null_filter_and_refuses_bad_ones() {
        let (ctx, _d) = test_ctx();
        insert_msg(&ctx, &cached("a", "inbox"));
        let res = ok(query(&ctx, json!({"filter": null})).await);
        assert_eq!(query_ids(&res), vec!["a"]);
        assert_eq!(
            err_kind(query(&ctx, json!({"filter": {"operator": "XOR", "conditions": []}})).await),
            "invalidArguments"
        );
        assert_eq!(
            err_kind(query(&ctx, json!({"filter": {"minSize": "big"}})).await),
            "invalidArguments"
        );
        assert_eq!(
            err_kind(query(&ctx, json!({"sort": [{"property": "bogus"}]})).await),
            "unsupportedSort"
        );
    }

    #[tokio::test]
    async fn query_sorts_by_keyword_and_numbers_parameters_correctly() {
        let (ctx, _d) = test_ctx();
        insert_in_thread(&ctx, "old-flagged", "t1", 1 | 4, 1);
        insert_in_thread(&ctx, "mid", "t2", 1, 2);
        insert_in_thread(&ctx, "new-flagged", "t3", 1 | 4, 3);
        insert_in_thread(&ctx, "draft", "t4", 16, 4);

        let sort = json!([
            {"property": "hasKeyword", "keyword": "$flagged", "isAscending": false},
            {"property": "receivedAt", "isAscending": false}
        ]);
        let res = ok(query(
            &ctx,
            json!({"filter": {"notKeyword": "$draft"}, "sort": sort}),
        )
        .await);
        assert_eq!(query_ids(&res), vec!["new-flagged", "old-flagged", "mid"]);
        assert_eq!(res["total"], json!(3));

        let paged = ok(query(
            &ctx,
            json!({"filter": {"notKeyword": "$draft"}, "sort": sort, "position": 1, "limit": 1}),
        )
        .await);
        assert_eq!(query_ids(&paged), vec!["old-flagged"]);

        let anchored = ok(query(
            &ctx,
            json!({"filter": {"notKeyword": "$draft"}, "sort": sort, "anchor": "mid", "limit": 5}),
        )
        .await);
        assert_eq!(anchored["position"], json!(2));
        assert_eq!(query_ids(&anchored), vec!["mid"]);
    }

    #[tokio::test]
    async fn query_sorts_by_thread_keyword_like_the_rfc_example() {
        let (ctx, _d) = test_ctx();
        insert_in_thread(&ctx, "plain", "t1", 0, 3);
        insert_in_thread(&ctx, "flagged-thread-old", "t2", 4, 1);
        insert_in_thread(&ctx, "flagged-thread-new", "t2", 0, 2);

        let res = ok(query(
            &ctx,
            json!({"sort": [
                {"property": "someInThreadHaveKeyword", "keyword": "$flagged", "isAscending": false},
                {"property": "receivedAt", "isAscending": false}
            ]}),
        )
        .await);
        assert_eq!(
            query_ids(&res),
            vec!["flagged-thread-new", "flagged-thread-old", "plain"]
        );
    }

    #[tokio::test]
    async fn query_sorts_by_recipients() {
        let (ctx, _d) = test_ctx();
        for (id, to) in [("b", "Bea <bea@example.com>"), ("a", "adam@example.com"), ("c", "Cy <cy@example.com>")] {
            let mut m = cached(id, "inbox");
            m.recipients = Some(to.to_string());
            insert_msg(&ctx, &m);
        }
        let res = ok(query(&ctx, json!({"sort": [{"property": "to"}]})).await);
        assert_eq!(query_ids(&res), vec!["a", "b", "c"]);
    }

    #[tokio::test]
    async fn query_dates_compare_instants_across_offsets() {
        let (ctx, _d) = test_ctx();
        let mut early = cached("early", "inbox");
        early.date = Some("2026-05-21T11:00:00+02:00".to_string());
        let mut late = cached("late", "inbox");
        late.date = Some("2026-05-21T09:30:00Z".to_string());
        insert_msg(&ctx, &early);
        insert_msg(&ctx, &late);

        let res = ok(query(&ctx, json!({"filter": {"after": "2026-05-21T09:15:00Z"}})).await);
        assert_eq!(res["ids"], json!(["late"]));
        let res = ok(query(&ctx, json!({"filter": {"before": "2026-05-21T09:15:00Z"}})).await);
        assert_eq!(res["ids"], json!(["early"]));
        let res = ok(query(
            &ctx,
            json!({"sort": [{"property": "receivedAt", "isAscending": false}]}),
        )
        .await);
        assert_eq!(res["ids"], json!(["late", "early"]));
    }

    #[test]
    fn build_filter_or_and_not() {
        let id_to_label = HashMap::new();
        let f = json!({"operator": "OR", "conditions": []});
        let (sql, _p) = build_filter(Some(&f), &id_to_label);
        assert!(sql.contains("1=0"));
        let f2 = json!({"operator": "NOT", "conditions": []});
        let (sql2, _p2) = build_filter(Some(&f2), &id_to_label);
        assert!(sql2.contains("1=1"));
    }

    #[test]
    fn build_filter_unknown_mailbox_is_false() {
        let id_to_label = HashMap::new();
        let f = json!({"inMailbox": "does-not-exist"});
        let (sql, params) = build_filter(Some(&f), &id_to_label);
        assert!(sql.contains("1=0"));
        assert!(params.is_empty());
    }

    #[tokio::test]
    async fn query_changes_unsupported() {
        let (ctx, _d) = test_ctx();
        let err = err_kind(query_changes(&ctx, json!({})).await);
        assert_eq!(err, "cannotCalculateChanges");
    }

    #[tokio::test]
    async fn changes_requires_since_state() {
        let (ctx, _d) = test_ctx();
        let err = err_kind(changes(&ctx, json!({})).await);
        assert_eq!(err, "invalidArguments");
    }

    #[tokio::test]
    async fn changes_returns_partitioned_ops() {
        let (ctx, _d) = test_ctx();
        ctx.db.jmap_change_log_append("Email", 1, "a", "created").unwrap();
        ctx.db.jmap_change_log_append("Email", 2, "a", "updated").unwrap();
        ctx.db.jmap_change_log_append("Email", 3, "b", "created").unwrap();
        let res = ok(changes(&ctx, json!({"sinceState": "0"})).await);
        let created = res["created"].as_array().unwrap();
        assert!(created.contains(&json!("a")));
        assert!(created.contains(&json!("b")));
        assert!(res["updated"].as_array().unwrap().is_empty());
    }

    #[tokio::test]
    async fn changes_honour_max_changes_without_splitting_a_state() {
        let (ctx, _d) = test_ctx();
        ctx.db.jmap_change_log_append("Email", 1, "a", "created").unwrap();
        ctx.db.jmap_change_log_append("Email", 2, "b", "created").unwrap();
        ctx.db.jmap_change_log_append("Email", 2, "c", "created").unwrap();
        ctx.db.jmap_change_log_append("Email", 3, "d", "created").unwrap();
        ctx.db.jmap_state_bump("Email").unwrap();

        let first = ok(changes(&ctx, json!({"sinceState": "0", "maxChanges": 2})).await);
        assert_eq!(first["created"], json!(["a"]));
        assert_eq!(first["hasMoreChanges"], json!(true));
        assert_eq!(first["newState"], json!("1"));

        let second = ok(changes(&ctx, json!({"sinceState": "1", "maxChanges": 2})).await);
        let mut created: Vec<_> = second["created"].as_array().unwrap().iter().map(|v| v.as_str().unwrap().to_string()).collect();
        created.sort();
        assert_eq!(created, ["b", "c"]);
        assert_eq!(second["hasMoreChanges"], json!(true));
        assert_eq!(second["newState"], json!("2"));

        let third = ok(changes(&ctx, json!({"sinceState": "2", "maxChanges": 2})).await);
        assert_eq!(third["created"], json!(["d"]));
        assert_eq!(third["hasMoreChanges"], json!(false));
    }

    #[tokio::test]
    async fn changes_never_returns_more_than_max_changes() {
        let (ctx, _d) = test_ctx();
        let ids: Vec<String> = (0..250).map(|i| format!("m{i}")).collect();
        let refs: Vec<&str> = ids.iter().map(String::as_str).collect();
        ctx.db.jmap_record_updated_batch("Email", &refs).unwrap();

        let mut since = "0".to_string();
        let mut updated = Vec::new();
        loop {
            let page = ok(changes(&ctx, json!({"sinceState": since, "maxChanges": 120})).await);
            let batch = page["updated"].as_array().unwrap();
            assert!(batch.len() <= 120);
            updated.extend(batch.iter().map(|v| v.as_str().unwrap().to_string()));
            since = page["newState"].as_str().unwrap().to_string();
            if page["hasMoreChanges"] == json!(false) {
                break;
            }
        }
        let mut expected = ids.clone();
        expected.sort();
        updated.sort();
        assert_eq!(updated, expected, "every id arrives exactly once");

        assert_eq!(
            err_kind(changes(&ctx, json!({"sinceState": "0", "maxChanges": 50})).await),
            "cannotCalculateChanges",
            "a 100 id state cannot be sent in a 50 change answer"
        );
    }

    #[tokio::test]
    async fn changes_reject_a_max_changes_that_is_not_positive() {
        let (ctx, _d) = test_ctx();
        for bad in [json!(0), json!(-1), json!("5"), json!(1.5)] {
            let err = err_kind(changes(&ctx, json!({"sinceState": "0", "maxChanges": bad})).await);
            assert_eq!(err, "invalidArguments");
        }
    }

    #[test]
    fn message_ids_are_reported_without_angle_brackets() {
        assert_eq!(message_id_values("<one@example.test>"), json!(["one@example.test"]));
        assert_eq!(message_id_values("one@example.test"), json!(["one@example.test"]));
        assert_eq!(message_id_values(" <one@example.test> "), json!(["one@example.test"]));
        assert_eq!(message_id_values(""), Value::Null);
        assert_eq!(message_id_values("two words"), Value::Null);
        let mut m = cached("mid", "inbox");
        m.raw_headers = Some(json!({"message_id": "<c@x.test>"}).to_string());
        let v = serialize_email(&m, &HashMap::new(), &GetOptions::default(), &[], &[]);
        assert_eq!(v["messageId"], json!(["c@x.test"]));
        m.raw_headers = Some(json!({"message_id": null}).to_string());
        let v = serialize_email(&m, &HashMap::new(), &GetOptions::default(), &[], &[]);
        assert_eq!(v["messageId"], Value::Null);
    }

    #[test]
    fn keywords_include_forwarded() {
        let mut m = cached("fw", "inbox");
        m.flags = 1 | 32;
        let v = serialize_email(&m, &HashMap::new(), &GetOptions::default(), &[], &[]);
        assert_eq!(v["keywords"], json!({"$seen": true, "$forwarded": true}));
    }

    #[test]
    fn sender_is_only_the_sender_header_and_dates_are_utc() {
        let mut m = cached("dt", "inbox");
        m.date = Some("2026-05-21T12:00:00+02:00".to_string());
        let v = serialize_email(&m, &HashMap::new(), &GetOptions::default(), &[], &[]);
        assert_eq!(v["sender"], Value::Null);
        assert_eq!(v["from"][0]["email"], "alice@example.com");
        assert_eq!(v["receivedAt"], "2026-05-21T10:00:00Z");
        assert_eq!(v["sentAt"], "2026-05-21T10:00:00Z");
        m.date = Some("Thu, 21 May 2026 10:00:00 +0000".to_string());
        let v = serialize_email(&m, &HashMap::new(), &GetOptions::default(), &[], &[]);
        assert_eq!(v["receivedAt"], "2026-05-21T10:00:00Z");
        m.date = None;
        let v = serialize_email(&m, &HashMap::new(), &GetOptions::default(), &[], &[]);
        assert_eq!(v["sentAt"], Value::Null);
        assert!(v["receivedAt"].as_str().unwrap().ends_with('Z'));
    }

    #[tokio::test]
    async fn get_lists_an_id_once_and_rejects_bad_arguments() {
        let (ctx, _d) = test_ctx();
        insert_msg(&ctx, &cached("d1", "inbox"));
        let res = ok(get(&ctx, json!({"ids": ["d1", "d1", "gone", "gone"], "properties": ["subject"]})).await);
        assert_eq!(res["list"].as_array().unwrap().len(), 1);
        assert_eq!(res["notFound"], json!(["gone"]));
        for bad in [
            json!({}),
            json!({"ids": "d1"}),
            json!({"ids": ["d1"], "properties": ["subject", "nope"]}),
            json!({"ids": ["d1"], "properties": ["header:From:asDate"]}),
            json!({"ids": ["d1"], "bodyProperties": ["nope"]}),
            json!({"ids": ["d1"], "fetchAllBodyValues": 1}),
            json!({"ids": ["d1"], "maxBodyValueBytes": "9"}),
        ] {
            assert_eq!(err_kind(get(&ctx, bad.clone()).await), "invalidArguments", "{}", bad);
        }
    }

    #[tokio::test]
    async fn get_without_properties_returns_the_default_set() {
        let (ctx, _d) = test_ctx();
        insert_msg(&ctx, &cached("p1", "inbox"));
        let res = ok(get(&ctx, json!({"ids": ["p1"]})).await);
        let mut keys: Vec<&str> = res["list"][0].as_object().unwrap().keys().map(String::as_str).collect();
        keys.sort_unstable();
        let mut expected = crate::jmap::email_model::DEFAULT_PROPERTIES.to_vec();
        expected.sort_unstable();
        assert_eq!(keys, expected);
        assert_eq!(res["list"][0]["bodyValues"], json!({}));
    }

    #[tokio::test]
    async fn body_values_follow_the_fetch_arguments() {
        let (ctx, _d) = test_ctx();
        insert_msg(&ctx, &cached("v1", "inbox"));
        let values = |args: Value| {
            let ctx = ctx.clone();
            async move {
                let mut args = args;
                args["ids"] = json!(["v1"]);
                ok(get(&ctx, args).await)["list"][0]["bodyValues"].clone()
            }
        };
        assert_eq!(values(json!({"properties": ["bodyValues", "textBody"]})).await, json!({}));
        for flag in ["fetchTextBodyValues", "fetchHTMLBodyValues", "fetchAllBodyValues"] {
            let got = values(json!({"properties": ["bodyValues"], flag: true})).await;
            assert_eq!(
                got,
                json!({"1": {"value": "this is the body text here", "isEncodingProblem": false, "isTruncated": false}}),
                "{}",
                flag
            );
        }
        let cut = values(json!({"fetchTextBodyValues": true, "maxBodyValueBytes": 7})).await;
        assert_eq!(cut["1"]["value"], "this is");
        assert_eq!(cut["1"]["isTruncated"], true);
        let whole = values(json!({"fetchTextBodyValues": true, "maxBodyValueBytes": 26})).await;
        assert_eq!(whole["1"]["isTruncated"], false);
    }

    #[tokio::test]
    async fn body_values_give_each_text_part_its_own_text() {
        let (ctx, _d) = test_ctx();
        insert_msg(&ctx, &cached("tv", "inbox"));
        let text = |seq: i64, content_type: &str, size: i64, data: &[u8]| CachedAttachment {
            seq,
            name: format!("notes{}.txt", seq),
            content_type: content_type.to_string(),
            content_id: None,
            is_inline: false,
            size,
            data: data.to_vec(),
        };
        ctx.db
            .replace_message_attachments(
                "tv",
                &[
                    text(0, "text/plain", 17, b"line one\nline two"),
                    text(1, "text/csv", 4, b"caf\xe9"),
                    text(2, "text/plain", 9, b""),
                    text(3, "text/plain", 0, b""),
                    text(4, "application/pdf", 4, b"%PDF"),
                ],
            )
            .unwrap();
        ctx.db.set_attachments_state("tv", ATTACHMENTS_STORED).unwrap();

        let body = json!({"value": "this is the body text here", "isEncodingProblem": false, "isTruncated": false});
        let res = ok(get(&ctx, json!({"ids": ["tv"], "properties": ["bodyValues"], "fetchAllBodyValues": true})).await);
        assert_eq!(
            res["list"][0]["bodyValues"],
            json!({
                "1": body,
                "2": {"value": "line one\nline two", "isEncodingProblem": false, "isTruncated": false},
                "3": {"value": "caf\u{fffd}", "isEncodingProblem": true, "isTruncated": false},
                "5": {"value": "", "isEncodingProblem": false, "isTruncated": false},
            })
        );
        let res = ok(get(&ctx, json!({"ids": ["tv"], "properties": ["bodyValues"], "fetchTextBodyValues": true})).await);
        assert_eq!(res["list"][0]["bodyValues"], json!({"1": body}));
    }

    #[test]
    fn an_attachment_declared_as_multipart_is_listed_as_a_file() {
        let m = cached("mp", "inbox");
        let options = selecting(&["bodyStructure", "attachments"]);
        for declared in ["multipart/mixed", "Multipart/Report; boundary=x"] {
            let mut part = pdf(0);
            part.content_type = declared.to_string();
            let v = serialize_email(&m, &HashMap::new(), &options, &[part], &[]);
            let attached = v["attachments"].as_array().unwrap();
            assert_eq!(attached.len(), 1, "{}", declared);
            assert_eq!(attached[0]["type"], "application/octet-stream");
            assert_eq!(attached[0]["name"], "report0.pdf");
            assert_eq!(attached[0]["blobId"], "mp_att_0");
            assert_eq!(v["bodyStructure"]["subParts"][1]["type"], "application/octet-stream");
        }
    }

    #[tokio::test]
    async fn header_properties_do_not_depend_on_the_other_properties() {
        let (ctx, _d) = test_ctx();
        let mut m = cached("hp", "inbox");
        m.raw_headers = Some(json!({"is_html": true, "attachment_count": 1}).to_string());
        m.body_text = Some("<p>photo below</p>".to_string());
        insert_msg(&ctx, &m);
        ctx.db.replace_message_attachments("hp", &[photo_part(0, "<never@x>")]).unwrap();
        ctx.db.set_attachments_state("hp", ATTACHMENTS_STORED).unwrap();

        for properties in [json!(["header:Content-Type"]), json!(["header:Content-Type", "preview"])] {
            let res = ok(get(&ctx, json!({"ids": ["hp"], "properties": properties})).await);
            let value = res["list"][0]["header:Content-Type"].as_str().unwrap();
            assert!(value.contains("multipart/mixed"), "{}: {}", properties, value);
        }
        for properties in [json!(["headers"]), json!(["headers", "preview"])] {
            let res = ok(get(&ctx, json!({"ids": ["hp"], "properties": properties})).await);
            let headers = res["list"][0]["headers"].as_array().unwrap();
            let content_type = headers.iter().find(|h| h["name"] == "Content-Type").unwrap();
            let value = content_type["value"].as_str().unwrap();
            assert!(value.contains("multipart/mixed"), "{}: {}", properties, value);
        }
    }

    #[test]
    fn a_plain_body_is_listed_as_both_text_and_html_body() {
        let m = cached("tb", "inbox");
        let v = serialize_email(&m, &HashMap::new(), &GetOptions::default(), &[], &[]);
        assert_eq!(v["textBody"], v["htmlBody"]);
        assert_eq!(v["textBody"][0]["type"], "text/plain");
        assert_eq!(v["textBody"][0]["partId"], "1");
        assert_eq!(v["textBody"][0]["blobId"], "tb_body");
        assert_eq!(v["blobId"], "tb");
        assert_eq!(v["attachments"], json!([]));
        for property in ["language", "location", "name", "disposition", "cid"] {
            assert_eq!(v["textBody"][0].get(property), Some(&Value::Null), "{}", property);
        }
    }

    #[test]
    fn body_properties_choose_what_each_part_shows() {
        let m = cached("bp", "inbox");
        let mut options = selecting(&["textBody", "bodyStructure"]);
        options.body_properties = Some(vec!["partId".to_string(), "type".to_string()]);
        let v = serialize_email(&m, &HashMap::new(), &options, &[], &[]);
        assert_eq!(v["textBody"], json!([{"partId": "1", "type": "text/plain"}]));
        assert_eq!(v["bodyStructure"], json!({"partId": "1", "type": "text/plain"}));
    }

    fn pdf(seq: i64) -> CachedAttachment {
        CachedAttachment {
            seq,
            name: format!("report{}.pdf", seq),
            content_type: "application/pdf".to_string(),
            content_id: None,
            is_inline: false,
            size: 2048,
            data: Vec::new(),
        }
    }

    #[test]
    fn the_body_structure_mirrors_the_downloaded_message() {
        let mut m = cached("bs", "inbox");
        m.body_text = Some("<p>see</p><img src=\"cid:shown@x\">".to_string());
        m.raw_headers = Some(json!({"is_html": true, "attachment_count": 2}).to_string());
        let options = selecting(&["bodyStructure", "textBody", "htmlBody", "attachments", "hasAttachment"]);

        let parts = [photo_part(0, "<shown@x>"), pdf(1)];
        let v = serialize_email(&m, &HashMap::new(), &options, &parts, &[]);
        let root = &v["bodyStructure"];
        assert_eq!(root["type"], "multipart/mixed");
        assert_eq!(root["partId"], Value::Null);
        assert_eq!(root["blobId"], Value::Null);
        assert_eq!(root["subParts"][0]["type"], "multipart/related");
        assert_eq!(root["subParts"][0]["subParts"][0]["partId"], "1.1");
        assert_eq!(root["subParts"][0]["subParts"][1]["disposition"], "inline");
        assert_eq!(root["subParts"][1]["name"], "report1.pdf");
        assert_eq!(v["htmlBody"][0]["partId"], "1.1");
        assert_eq!(v["textBody"][0]["partId"], "1.1");
        let attached: Vec<_> = v["attachments"].as_array().unwrap().iter().map(|p| p["name"].clone()).collect();
        assert_eq!(attached, [json!("IMG_0.jpeg"), json!("report1.pdf")]);
        assert_eq!(v["hasAttachment"], true);

        let rendered = crate::message_render::render_layout(&m, &parts);
        assert!(rendered.header().contains("multipart/mixed"));
        assert!(rendered.part_header("1").unwrap().contains("multipart/related"));

        let only_files = serialize_email(&m, &HashMap::new(), &options, &[pdf(0)], &[]);
        assert_eq!(only_files["bodyStructure"]["type"], "multipart/mixed");
        assert_eq!(only_files["bodyStructure"]["subParts"][1]["partId"], "2");
        let only_inline = serialize_email(&m, &HashMap::new(), &options, &[photo_part(0, "<shown@x>")], &[]);
        assert_eq!(only_inline["bodyStructure"]["type"], "multipart/related");
        assert_eq!(only_inline["bodyStructure"]["subParts"][1]["partId"], "2");
    }

    #[test]
    fn the_size_is_that_of_the_downloaded_message() {
        let mut m = cached("sz", "inbox");
        m.raw_headers = Some(json!({"message_id": "<z@x.test>", "cc": "Dee <dee@example.test>", "in_reply_to": "<y@x.test>"}).to_string());
        let v = serialize_email(&m, &HashMap::new(), &selecting(&["size"]), &[], &[]);
        assert_eq!(v["size"], crate::jmap::mime::build_rfc5322(&m, &[]).len());
        let parts = [pdf(0)];
        let v = serialize_email(&m, &HashMap::new(), &selecting(&["size"]), &parts, &[]);
        assert_eq!(v["size"], crate::message_render::rendered_size(&m, &parts));
    }

    #[test]
    fn header_properties_read_the_headers_of_the_message() {
        let mut m = cached("hd", "inbox");
        m.subject = Some("Lunch".to_string());
        m.raw_headers = Some(
            json!({
                "message_id": "<z@x.test>",
                "in_reply_to": "<y@x.test>",
                "cc": "Dee <dee@example.test>",
                "reply_to": "list@example.test",
            })
            .to_string(),
        );
        let options = selecting(&[
            "header:Subject",
            "header:subject:asText",
            "header:Message-ID:asMessageIds",
            "header:In-Reply-To:asMessageIds:all",
            "header:Cc:asAddresses",
            "header:Reply-To:asGroupedAddresses",
            "header:Date:asDate",
            "header:X-Missing",
            "header:X-Missing:all",
            "headers",
        ]);
        let v = serialize_email(&m, &HashMap::new(), &options, &[], &[]);
        assert_eq!(v["header:Subject"], " Lunch");
        assert_eq!(v["header:subject:asText"], "Lunch");
        assert_eq!(v["header:Message-ID:asMessageIds"], json!(["z@x.test"]));
        assert_eq!(v["header:In-Reply-To:asMessageIds:all"], json!([["y@x.test"]]));
        assert_eq!(v["header:Cc:asAddresses"], json!([{"name": "Dee", "email": "dee@example.test"}]));
        assert_eq!(v["header:Reply-To:asGroupedAddresses"], json!([{"name": null, "addresses": [{"name": null, "email": "list@example.test"}]}]));
        assert_eq!(v["header:Date:asDate"], "2026-05-21T10:00:00Z");
        assert_eq!(v["header:X-Missing"], Value::Null);
        assert_eq!(v["header:X-Missing:all"], json!([]));
        let names: Vec<_> = v["headers"].as_array().unwrap().iter().map(|h| h["name"].as_str().unwrap().to_string()).collect();
        assert!(names.starts_with(&["Date".to_string(), "From".to_string(), "To".to_string()]));
        assert!(names.contains(&"Cc".to_string()) && names.contains(&"In-Reply-To".to_string()));
    }

    #[test]
    fn part_headers_come_from_the_rendered_message() {
        let mut m = cached("ph", "inbox");
        m.raw_headers = Some(json!({"is_html": false, "attachment_count": 1}).to_string());
        let mut options = selecting(&["bodyStructure"]);
        options.body_properties = Some(vec!["partId".to_string(), "header:Content-Type:asText".to_string()]);
        let v = serialize_email(&m, &HashMap::new(), &options, &[pdf(0)], &[]);
        let sub_parts = v["bodyStructure"]["subParts"].as_array().unwrap();
        assert_eq!(sub_parts[0]["header:Content-Type:asText"], "text/plain; charset=utf-8");
        assert!(sub_parts[1]["header:Content-Type:asText"].as_str().unwrap().starts_with("application/pdf"));
        assert!(v["bodyStructure"]["header:Content-Type:asText"].as_str().unwrap().starts_with("multipart/mixed"));
    }

    type CapturedCalls = Arc<tokio::sync::Mutex<Vec<(String, String, Value)>>>;

    async fn spawn_mock_backend(fail: bool) -> (String, CapturedCalls) {
        use axum::extract::Path as AxumPath;
        use axum::{routing::delete, routing::patch, Json, Router};
        let calls: CapturedCalls = Arc::new(tokio::sync::Mutex::new(Vec::new()));
        let c1 = calls.clone();
        let c2 = calls.clone();
        let c3 = calls.clone();
        let c4 = calls.clone();
        let c5 = calls.clone();
        let app = Router::new()
            .route(
                "/mail/v1/tags",
                axum::routing::post(move |Json(body): Json<Value>| {
                    let calls = c4.clone();
                    async move {
                        calls
                            .lock()
                            .await
                            .push(("POST".to_string(), "tags".to_string(), body));
                        Json(json!({"id": "srv-tag", "success": true})).into_response()
                    }
                }),
            )
            .route(
                "/bridge/v1/messages/bulk/tags",
                axum::routing::post(move |Json(body): Json<Value>| {
                    let calls = c5.clone();
                    async move {
                        calls
                            .lock()
                            .await
                            .push(("POST".to_string(), "bulk/tags".to_string(), body));
                        Json(json!({"success": true})).into_response()
                    }
                }),
            )
            .route(
                "/bridge/v1/messages/bulk/tags/remove",
                axum::routing::post(move |Json(body): Json<Value>| {
                    let calls = c3.clone();
                    async move {
                        calls
                            .lock()
                            .await
                            .push(("POST".to_string(), "bulk/tags/remove".to_string(), body));
                        Json(json!({"success": true})).into_response()
                    }
                }),
            )
            .route(
                "/bridge/v1/messages/:id/metadata",
                patch(move |AxumPath(id): AxumPath<String>, Json(body): Json<Value>| {
                    let calls = c1.clone();
                    async move {
                        calls.lock().await.push(("PATCH".to_string(), id, body));
                        if fail {
                            (axum::http::StatusCode::INTERNAL_SERVER_ERROR, "boom").into_response()
                        } else {
                            Json(json!({"success": true})).into_response()
                        }
                    }
                }),
            )
            .route(
                "/mail/v1/messages/:id",
                delete(move |AxumPath(id): AxumPath<String>| {
                    let calls = c2.clone();
                    async move {
                        calls
                            .lock()
                            .await
                            .push(("DELETE".to_string(), id, Value::Null));
                        if fail {
                            (axum::http::StatusCode::INTERNAL_SERVER_ERROR, "boom").into_response()
                        } else {
                            Json(json!({"success": true})).into_response()
                        }
                    }
                }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        (format!("http://127.0.0.1:{}", port), calls)
    }

    use axum::response::IntoResponse;

    async fn test_ctx_with_backend(
        fail: bool,
    ) -> (Arc<JmapContext>, CapturedCalls, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let db = Arc::new(Database::open_with_key(dir.path(), &[9u8; 32]).unwrap());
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
        let (base, calls) = spawn_mock_backend(fail).await;
        let client = Arc::new(crate::api_client::ApiClient::new_with_base_url(&base));
        let (tx, _rx) = broadcast::channel(8);
        (JmapContext::new(session, db, client, tx), calls, dir)
    }

    #[tokio::test]
    async fn set_updates_keywords_via_full_object() {
        let (ctx, calls, _d) = test_ctx_with_backend(false).await;
        let mut m = cached("s1", "inbox");
        m.flags = 0;
        insert_msg(&ctx, &m);
        let args = json!({"update": {"s1": {"keywords": {"$seen": true, "$flagged": true}}}});
        let res = ok(set(&ctx, args, &mut HashMap::new()).await);
        assert!(res["updated"].as_object().unwrap().contains_key("s1"));
        let flags = ctx.db.get_message_flags_by_id("s1").unwrap();
        assert_eq!(flags, 1 | 4);

        let captured = calls.lock().await.clone();
        assert!(
            captured
                .iter()
                .any(|(m, id, body)| m == "PATCH" && id == "s1" && body["is_read"] == json!(true)),
            "read state must be pushed to backend: {:?}",
            captured
        );
        assert!(
            captured
                .iter()
                .any(|(m, id, body)| m == "PATCH" && id == "s1" && body["is_starred"] == json!(true)),
            "star state must be pushed to backend: {:?}",
            captured
        );
    }

    #[tokio::test]
    async fn get_reports_label_keywords_and_set_removes_them() {
        let (ctx, calls, _d) = test_ctx_with_backend(false).await;
        let mut m = cached("tg1", "inbox");
        m.flags = 1;
        insert_msg(&ctx, &m);
        ctx.db
            .replace_custom_tags(&[crate::db::CustomTag {
                tag_token: "tok-work".to_string(),
                server_id: "tag-1".to_string(),
                name: "Work Stuff".to_string(),
                keyword: crate::tags::keyword_for_name("Work Stuff"),
                position: 0,
            }])
            .unwrap();
        ctx.db.add_message_tag(&["tg1".to_string()], "tok-work").unwrap();

        let res = ok(get(&ctx, json!({"ids": ["tg1"], "properties": ["keywords"]})).await);
        assert_eq!(res["list"][0]["keywords"]["Work&ACA-Stuff"], json!(true));
        assert_eq!(res["list"][0]["keywords"]["$seen"], json!(true));

        let args = json!({"update": {"tg1": {"keywords/Work&ACA-Stuff": null}}});
        let res = ok(set(&ctx, args, &mut HashMap::new()).await);
        assert!(res["updated"].as_object().unwrap().contains_key("tg1"), "{:?}", res);
        assert!(ctx.db.message_tags(&["tg1".to_string()]).unwrap().is_empty());
        assert_eq!(ctx.db.get_message_flags_by_id("tg1").unwrap(), 1);
        let captured = calls.lock().await.clone();
        assert!(
            captured.iter().any(|(m, route, body)| m == "POST"
                && route == "bulk/tags/remove"
                && body["tag_token"] == json!("tok-work")
                && body["ids"] == json!(["tg1"])),
            "the label removal must be sent to the backend: {:?}",
            captured
        );
    }

    #[tokio::test]
    async fn set_rejects_a_keyword_that_cannot_name_a_label() {
        let (ctx, calls, _d) = test_ctx_with_backend(false).await;
        let mut m = cached("kw1", "inbox");
        m.flags = 0;
        insert_msg(&ctx, &m);
        for patch in [
            json!({"keywords/broken&shift": true, "keywords/$seen": true}),
            json!({"keywords": {"$seen": true, "broken&shift": true}}),
        ] {
            let res = ok(set(&ctx, json!({"update": {"kw1": patch}}), &mut HashMap::new()).await);
            assert_eq!(res["notUpdated"]["kw1"]["type"], json!("invalidProperties"), "{:?}", res);
            assert_eq!(res["notUpdated"]["kw1"]["properties"], json!(["keywords"]), "{:?}", res);
            assert!(res["updated"].as_object().unwrap().is_empty(), "{:?}", res);
        }
        assert!(calls.lock().await.is_empty());
        assert_eq!(ctx.db.get_message_flags_by_id("kw1").unwrap(), 0);
        assert!(ctx.db.list_custom_tags().unwrap().is_empty());
    }

    #[tokio::test]
    async fn full_keyword_replace_leaves_client_internal_keywords_alone() {
        let (ctx, calls, _d) = test_ctx_with_backend(false).await;
        let mut m = cached("kw2", "inbox");
        m.flags = 0;
        insert_msg(&ctx, &m);
        ctx.db
            .set_message_keywords("kw2", &["$label1".to_string(), "NonJunk".to_string()])
            .unwrap();
        let args = json!({"update": {"kw2": {"keywords": {"$seen": true, "$label2": true, "Forwarded": true}}}});
        let res = ok(set(&ctx, args, &mut HashMap::new()).await);
        assert!(res["updated"].as_object().unwrap().contains_key("kw2"), "{:?}", res);
        let stored = ctx.db.message_keywords("kw2").unwrap();
        assert!(stored.contains(&"$label1".to_string()), "{:?}", stored);
        assert!(stored.contains(&"NonJunk".to_string()), "{:?}", stored);
        assert!(ctx.db.list_custom_tags().unwrap().is_empty());
        let captured = calls.lock().await.clone();
        assert!(
            !captured.iter().any(|(m, _, _)| m == "POST"),
            "no label call is expected: {:?}",
            captured
        );
    }

    #[tokio::test]
    async fn one_set_call_creates_at_most_ten_labels() {
        let (ctx, calls, _d) = test_ctx_with_backend(false).await;
        ctx.session.write().await.identity_key = Some("test-ik".to_string());
        let mut first = cached("cap1", "inbox");
        first.flags = 0;
        insert_msg(&ctx, &first);
        let mut second = cached("cap2", "inbox");
        second.flags = 0;
        insert_msg(&ctx, &second);
        let mut first_patch = serde_json::Map::new();
        for n in 0..10 {
            first_patch.insert(format!("keywords/First{}", n), json!(true));
        }
        let args = json!({"update": {
            "cap1": Value::Object(first_patch),
            "cap2": {"keywords/Extra": true}
        }});
        let res = ok(set(&ctx, args, &mut HashMap::new()).await);
        assert!(res["updated"].as_object().unwrap().contains_key("cap1"), "{:?}", res);
        assert_eq!(res["notUpdated"]["cap2"]["type"], json!("overQuota"), "{:?}", res);
        assert_eq!(ctx.db.list_custom_tags().unwrap().len(), 10);
        assert!(ctx.db.message_tags(&["cap2".to_string()]).unwrap().is_empty());
        let captured = calls.lock().await.clone();
        assert_eq!(
            captured.iter().filter(|(_, route, _)| route == "tags").count(),
            10,
            "{:?}",
            captured
        );
    }

    #[tokio::test]
    async fn set_patch_per_keyword_toggle() {
        let (ctx, calls, _d) = test_ctx_with_backend(false).await;
        let mut m = cached("s2", "inbox");
        m.flags = 1;
        insert_msg(&ctx, &m);
        let args = json!({"update": {"s2": {"/keywords/$seen": false}}});
        ok(set(&ctx, args, &mut HashMap::new()).await);
        assert_eq!(ctx.db.get_message_flags_by_id("s2").unwrap(), 0);
        let captured = calls.lock().await.clone();
        assert!(captured
            .iter()
            .any(|(m, id, body)| m == "PATCH" && id == "s2" && body["is_read"] == json!(false)));
    }

    #[tokio::test]
    async fn set_patch_accepts_pointer_without_leading_slash() {
        let (ctx, calls, _d) = test_ctx_with_backend(false).await;
        let mut m = cached("s5", "inbox");
        m.flags = 0;
        insert_msg(&ctx, &m);
        let args = json!({"update": {"s5": {"keywords/$seen": true, "keywords/$flagged": true}}});
        let res = ok(set(&ctx, args, &mut HashMap::new()).await);
        assert!(
            res["updated"].as_object().unwrap().contains_key("s5"),
            "patch rejected: {}",
            res["notUpdated"]
        );
        assert_eq!(ctx.db.get_message_flags_by_id("s5").unwrap(), 1 | 4);
        let captured = calls.lock().await.clone();
        assert!(captured
            .iter()
            .any(|(m, id, body)| m == "PATCH" && id == "s5" && body["is_read"] == json!(true)));
    }

    #[test]
    fn normalize_patch_key_handles_both_forms_and_escapes() {
        assert_eq!(normalize_patch_key("keywords").as_deref(), Some("keywords"));
        assert_eq!(normalize_patch_key("/mailboxIds").as_deref(), Some("mailboxIds"));
        assert_eq!(normalize_patch_key("keywords/$seen").as_deref(), Some("/keywords/$seen"));
        assert_eq!(normalize_patch_key("/keywords/$seen").as_deref(), Some("/keywords/$seen"));
        assert_eq!(normalize_patch_key("mailboxIds/mbx_inbox").as_deref(), Some("/mailboxIds/mbx_inbox"));
        assert_eq!(normalize_patch_key("keywords/a~1b~0c").as_deref(), Some("/keywords/a/b~c"));
        assert_eq!(normalize_patch_key("keywords/~01").as_deref(), Some("/keywords/~1"));
        assert_eq!(normalize_patch_key("subject"), None);
        assert_eq!(normalize_patch_key("/keywordsx/$seen"), None);
        assert_eq!(normalize_patch_key("keywords/a/b"), None);
    }

    #[tokio::test]
    async fn set_rejects_non_keyword_patch() {
        let (ctx, _d) = test_ctx();
        insert_msg(&ctx, &cached("s3", "inbox"));
        let args = json!({"update": {"s3": {"subject": "x"}}});
        let res = ok(set(&ctx, args, &mut HashMap::new()).await);
        assert!(res["notUpdated"].as_object().unwrap().contains_key("s3"));
    }

    #[tokio::test]
    async fn set_destroys_message_on_backend_and_locally() {
        let (ctx, calls, _d) = test_ctx_with_backend(false).await;
        insert_msg(&ctx, &cached("s4", "inbox"));
        let args = json!({"destroy": ["s4"]});
        let res = ok(set(&ctx, args, &mut HashMap::new()).await);
        assert_eq!(res["destroyed"], json!(["s4"]));
        assert!(ctx.db.get_cached_message("s4").unwrap().is_none());
        let captured = calls.lock().await.clone();
        assert!(captured
            .iter()
            .any(|(m, id, _)| m == "DELETE" && id == "s4"));
    }

    #[tokio::test]
    async fn set_destroy_backend_failure_keeps_local_copy() {
        let (ctx, _calls, _d) = test_ctx_with_backend(true).await;
        insert_msg(&ctx, &cached("s5", "inbox"));
        let args = json!({"destroy": ["s5"]});
        let res = ok(set(&ctx, args, &mut HashMap::new()).await);
        assert!(res["destroyed"].as_array().unwrap().is_empty());
        assert_eq!(res["notDestroyed"]["s5"]["type"], json!("serverFail"));
        assert!(ctx.db.get_cached_message("s5").unwrap().is_some());
    }

    #[tokio::test]
    async fn set_destroy_missing_message_not_found() {
        let (ctx, calls, _d) = test_ctx_with_backend(false).await;
        let args = json!({"destroy": ["ghost"]});
        let res = ok(set(&ctx, args, &mut HashMap::new()).await);
        assert_eq!(res["notDestroyed"]["ghost"]["type"], json!("notFound"));
        assert!(calls.lock().await.is_empty());
    }

    #[tokio::test]
    async fn set_refuses_to_move_a_system_message_into_junk() {
        let (ctx, calls, _d) = test_ctx_with_backend(false).await;
        insert_msg(&ctx, &cached("sys-j", "inbox"));
        insert_msg(&ctx, &cached("plain-j", "inbox"));
        ctx.db.mark_system_messages(&["sys-j"]).unwrap();
        let args = json!({"update": {
            "sys-j": {"mailboxIds": {"mbx_spam": true}},
            "plain-j": {"mailboxIds": {"mbx_spam": true}}
        }});

        let res = ok(set(&ctx, args, &mut HashMap::new()).await);

        assert_eq!(res["notUpdated"]["sys-j"]["type"], json!("forbidden"));
        assert!(res["updated"].as_object().unwrap().contains_key("plain-j"));
        assert_eq!(ctx.db.get_cached_message("sys-j").unwrap().unwrap().folder, "inbox");
        assert_eq!(ctx.db.get_cached_message("plain-j").unwrap().unwrap().folder, "spam");
        assert!(!calls.lock().await.iter().any(|(_, id, _)| id == "sys-j"));
    }

    #[tokio::test]
    async fn set_moves_message_via_full_mailbox_ids() {
        let (ctx, calls, _d) = test_ctx_with_backend(false).await;
        insert_msg(&ctx, &cached("mv1", "inbox"));
        let args = json!({"update": {"mv1": {"mailboxIds": {"mbx_archive": true}}}});
        let res = ok(set(&ctx, args, &mut HashMap::new()).await);
        assert!(res["updated"].as_object().unwrap().contains_key("mv1"));
        assert_eq!(
            ctx.db.get_cached_message("mv1").unwrap().unwrap().folder,
            "archive"
        );
        let captured = calls.lock().await.clone();
        assert!(captured.iter().any(|(m, id, body)| m == "PATCH"
            && id == "mv1"
            && body["is_archived"] == json!(true)));
    }

    #[tokio::test]
    async fn set_moves_message_via_per_key_patch() {
        let (ctx, calls, _d) = test_ctx_with_backend(false).await;
        insert_msg(&ctx, &cached("mv2", "inbox"));
        let args = json!({"update": {"mv2": {
            "mailboxIds/mbx_trash": true,
            "mailboxIds/mbx_inbox": Value::Null
        }}});
        let res = ok(set(&ctx, args, &mut HashMap::new()).await);
        assert!(
            res["updated"].as_object().unwrap().contains_key("mv2"),
            "move rejected: {}",
            res["notUpdated"]
        );
        assert_eq!(
            ctx.db.get_cached_message("mv2").unwrap().unwrap().folder,
            "trash"
        );
        let captured = calls.lock().await.clone();
        assert!(captured.iter().any(|(m, id, body)| m == "PATCH"
            && id == "mv2"
            && body["is_trashed"] == json!(true)));
    }

    #[tokio::test]
    async fn set_move_to_drafts_rejected() {
        let (ctx, calls, _d) = test_ctx_with_backend(false).await;
        insert_msg(&ctx, &cached("mv3", "inbox"));
        let args = json!({"update": {"mv3": {"mailboxIds": {"mbx_drafts": true}}}});
        let res = ok(set(&ctx, args, &mut HashMap::new()).await);
        assert_eq!(res["notUpdated"]["mv3"]["type"], json!("invalidProperties"));
        assert!(calls.lock().await.is_empty());
        assert_eq!(
            ctx.db.get_cached_message("mv3").unwrap().unwrap().folder,
            "inbox"
        );
    }

    #[tokio::test]
    async fn set_move_to_unknown_mailbox_rejected() {
        let (ctx, _calls, _d) = test_ctx_with_backend(false).await;
        insert_msg(&ctx, &cached("mv4", "inbox"));
        let args = json!({"update": {"mv4": {"mailboxIds": {"mbx_ghost": true}}}});
        let res = ok(set(&ctx, args, &mut HashMap::new()).await);
        assert_eq!(res["notUpdated"]["mv4"]["type"], json!("invalidProperties"));
    }

    #[tokio::test]
    async fn set_move_backend_failure_keeps_folder() {
        let (ctx, _calls, _d) = test_ctx_with_backend(true).await;
        insert_msg(&ctx, &cached("mv5", "inbox"));
        let args = json!({"update": {"mv5": {"mailboxIds": {"mbx_archive": true}}}});
        let res = ok(set(&ctx, args, &mut HashMap::new()).await);
        assert_eq!(res["notUpdated"]["mv5"]["type"], json!("serverFail"));
        assert_eq!(
            ctx.db.get_cached_message("mv5").unwrap().unwrap().folder,
            "inbox"
        );
    }

    #[tokio::test]
    async fn set_create_reports_not_created() {
        let (ctx, _calls, _d) = test_ctx_with_backend(false).await;
        let args = json!({"create": {"draft1": {"subject": "x"}}});
        let res = ok(set(&ctx, args, &mut HashMap::new()).await);
        assert_eq!(res["notCreated"]["draft1"]["type"], json!("forbidden"));
    }

    #[tokio::test]
    async fn set_rejects_stale_if_in_state() {
        let (ctx, calls, _d) = test_ctx_with_backend(false).await;
        let mut m = cached("st1", "inbox");
        m.flags = 0;
        insert_msg(&ctx, &m);
        let args = json!({
            "ifInState": "999",
            "update": {"st1": {"/keywords/$seen": true}},
            "destroy": ["st1"]
        });
        assert_eq!(err_kind(set(&ctx, args, &mut HashMap::new()).await), "stateMismatch");
        assert!(calls.lock().await.is_empty());
        assert_eq!(ctx.db.get_message_flags_by_id("st1").unwrap(), 0);
        assert!(ctx.db.get_cached_message("st1").unwrap().is_some());
    }

    #[tokio::test]
    async fn set_accepts_matching_if_in_state() {
        let (ctx, _calls, _d) = test_ctx_with_backend(false).await;
        let mut m = cached("st2", "inbox");
        m.flags = 0;
        insert_msg(&ctx, &m);
        let state = ctx.db.jmap_state_get("Email").unwrap_or(0).to_string();
        let args = json!({
            "ifInState": state,
            "update": {"st2": {"keywords": {"$seen": true}}}
        });
        let res = ok(set(&ctx, args, &mut HashMap::new()).await);
        assert_eq!(res["oldState"], json!(state));
        assert!(res["updated"].as_object().unwrap().contains_key("st2"));
    }

    #[tokio::test]
    async fn set_records_changes_and_broadcasts() {
        let (ctx, _calls, _d) = test_ctx_with_backend(false).await;
        let mut rx = ctx.broadcaster.subscribe();
        let mut m = cached("bc1", "inbox");
        m.flags = 0;
        insert_msg(&ctx, &m);
        insert_msg(&ctx, &cached("bc2", "inbox"));
        let args = json!({
            "update": {"bc1": {"/keywords/$seen": true}},
            "destroy": ["bc2"]
        });
        let old_state = ctx.db.jmap_state_get("Email").unwrap_or(0);
        ok(set(&ctx, args, &mut HashMap::new()).await);

        let change = rx.try_recv().expect("state change must broadcast");
        assert!(change.changed.contains_key("Email"));
        assert!(change.changed.contains_key("Mailbox"));

        let res = ok(changes(&ctx, json!({"sinceState": old_state.to_string()})).await);
        assert!(res["updated"].as_array().unwrap().contains(&json!("bc1")));
        assert!(res["destroyed"].as_array().unwrap().contains(&json!("bc2")));
    }

    #[test]
    fn notice_text_is_the_same_in_value_size_preview_and_download() {
        let one_line_start = |text: &str| {
            let line = text.split_whitespace().collect::<Vec<_>>().join(" ");
            line.chars().take(256).collect::<String>()
        };
        let mut m = cached("nt1", "inbox");
        m.raw_headers = Some(json!({"is_html": true, "sender_unverified": true}).to_string());
        m.body_text = Some("<style>p{}</style><p>Hello <a href=\"https://b.example\">there</a></p><p hidden>secret</p>".to_string());
        let v = serialize_email(&m, &HashMap::new(), &text_values(), &[], &[]);
        let expected = format!("{}\r\n\r\nHello there (https://b.example)", crate::message_render::SENDER_UNVERIFIED_NOTE);
        assert_eq!(v.pointer("/bodyValues/1/value").unwrap(), &json!(expected.replace("\r\n", "\n")));
        assert_eq!(v["textBody"][0]["size"], expected.len());
        assert_eq!(v["textBody"][0]["type"], "text/plain");
        let preview = v["preview"].as_str().unwrap();
        assert!(preview.starts_with("[Aster Bridge") && !preview.contains('<'), "{preview}");
        assert_eq!(preview, one_line_start(&expected));
        assert_eq!(crate::jmap::mime::text_part(&m), (expected.clone(), false));
        let download = crate::jmap::mime::build_rfc5322(&m, &[]);
        assert!(String::from_utf8_lossy(download.as_ref()).ends_with(&expected));
        assert_eq!(crate::jmap::mime::message_size(&m, &[]), download.len());
    }

    async fn spawn_delete_status_backend(status: u16) -> (String, CapturedCalls) {
        use axum::extract::Path as AxumPath;
        use axum::{routing::delete, Router};
        let calls: CapturedCalls = Arc::new(tokio::sync::Mutex::new(Vec::new()));
        let c_draft = calls.clone();
        let c_item = calls.clone();
        let code = axum::http::StatusCode::from_u16(status).unwrap();
        let app = Router::new()
            .route(
                "/mail/v1/drafts/:id",
                delete(move |AxumPath(id): AxumPath<String>| {
                    let calls = c_draft.clone();
                    async move {
                        calls.lock().await.push((
                            "DELETE".to_string(),
                            format!("drafts/{}", id),
                            Value::Null,
                        ));
                        (code, "NOT_FOUND").into_response()
                    }
                }),
            )
            .route(
                "/mail/v1/messages/:id",
                delete(move |AxumPath(id): AxumPath<String>| {
                    let calls = c_item.clone();
                    async move {
                        calls.lock().await.push((
                            "DELETE".to_string(),
                            format!("messages/{}", id),
                            Value::Null,
                        ));
                        (code, "NOT_FOUND").into_response()
                    }
                }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        (format!("http://127.0.0.1:{}", port), calls)
    }

    async fn test_ctx_delete_status(
        status: u16,
    ) -> (Arc<JmapContext>, CapturedCalls, tempfile::TempDir) {
        let (base_ctx, _unused, dir) = test_ctx_with_backend(false).await;
        let (base, calls) = spawn_delete_status_backend(status).await;
        let client = Arc::new(crate::api_client::ApiClient::new_with_base_url(&base));
        let (tx, _rx) = broadcast::channel(8);
        let ctx = JmapContext::new(base_ctx.session.clone(), base_ctx.db.clone(), client, tx);
        (ctx, calls, dir)
    }

    #[test]
    fn is_not_found_matches_only_a_404_api_error() {
        use crate::error::BridgeError;
        assert!(is_not_found(&BridgeError::Api("404 Not Found: NOT_FOUND".to_string())));
        assert!(!is_not_found(&BridgeError::Api("500 Internal Server Error: boom".to_string())));
        assert!(!is_not_found(&BridgeError::Api("403 Forbidden: no".to_string())));
        assert!(!is_not_found(&BridgeError::Auth("404".to_string())));
    }

    #[tokio::test]
    async fn set_destroy_draft_already_gone_on_server_counts_as_destroyed() {
        let (ctx, calls, _d) = test_ctx_delete_status(404).await;
        insert_msg(&ctx, &cached("gone-d", "drafts"));
        let old_state = ctx.db.jmap_state_get("Email").unwrap_or(0);

        let res = ok(set(&ctx, json!({"destroy": ["gone-d"]}), &mut HashMap::new()).await);

        assert_eq!(res["destroyed"], json!(["gone-d"]));
        assert!(res["notDestroyed"].as_object().unwrap().is_empty());
        assert!(ctx.db.get_cached_message("gone-d").unwrap().is_none());
        let captured = calls.lock().await.clone();
        assert!(captured.iter().any(|(_, id, _)| id == "drafts/gone-d"));
        assert!(captured.iter().any(|(_, id, _)| id == "messages/gone-d"));
        let changed = ok(changes(&ctx, json!({"sinceState": old_state.to_string()})).await);
        assert!(changed["destroyed"].as_array().unwrap().contains(&json!("gone-d")));
    }

    #[tokio::test]
    async fn set_destroy_message_already_gone_on_server_counts_as_destroyed() {
        let (ctx, calls, _d) = test_ctx_delete_status(404).await;
        insert_msg(&ctx, &cached("gone-m", "inbox"));

        let res = ok(set(&ctx, json!({"destroy": ["gone-m"]}), &mut HashMap::new()).await);

        assert_eq!(res["destroyed"], json!(["gone-m"]));
        assert!(res["notDestroyed"].as_object().unwrap().is_empty());
        assert!(ctx.db.get_cached_message("gone-m").unwrap().is_none());
        let captured = calls.lock().await.clone();
        assert!(captured.iter().all(|(_, id, _)| id == "messages/gone-m"));
        assert_eq!(captured.len(), 1);
    }

    #[tokio::test]
    async fn set_destroy_draft_server_error_is_still_server_fail() {
        let (ctx, calls, _d) = test_ctx_delete_status(500).await;
        insert_msg(&ctx, &cached("err-d", "drafts"));

        let res = ok(set(&ctx, json!({"destroy": ["err-d"]}), &mut HashMap::new()).await);

        assert!(res["destroyed"].as_array().unwrap().is_empty());
        assert_eq!(res["notDestroyed"]["err-d"]["type"], json!("serverFail"));
        assert!(ctx.db.get_cached_message("err-d").unwrap().is_some());
        let captured = calls.lock().await.clone();
        assert_eq!(captured.len(), 1);
        assert_eq!(captured[0].1, "drafts/err-d");
    }
}
