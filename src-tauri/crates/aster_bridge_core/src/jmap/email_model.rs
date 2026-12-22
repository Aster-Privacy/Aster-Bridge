//
// Aster Communications Inc.
//
// Copyright (c) 2026 Aster Communications Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later
//
//! The parts of the RFC 8621 section 4.1 Email object that do not depend on
//! how the bridge stores a message: the arguments of Email/get, the header
//! field properties and their parsed forms, and how the text bodies and
//! attachments are told apart in a body structure.
use mail_parser::{Address, HeaderName, HeaderValue, MessageParser};
use serde_json::{json, Value};

use crate::jmap::dispatcher::MethodError;

pub const EMAIL_PROPERTIES: &[&str] = &[
    "id", "blobId", "threadId", "mailboxIds", "keywords", "size", "receivedAt", "messageId",
    "inReplyTo", "references", "sender", "from", "to", "cc", "bcc", "replyTo", "subject", "sentAt",
    "hasAttachment", "preview", "bodyValues", "textBody", "htmlBody", "attachments", "bodyStructure",
    "headers",
];

/// What Email/get returns when `properties` is omitted (RFC 8621 section 4.2).
pub const DEFAULT_PROPERTIES: &[&str] = &[
    "id", "blobId", "threadId", "mailboxIds", "keywords", "size", "receivedAt", "messageId",
    "inReplyTo", "references", "sender", "from", "to", "cc", "bcc", "replyTo", "subject", "sentAt",
    "hasAttachment", "preview", "bodyValues", "textBody", "htmlBody", "attachments",
];

pub const BODY_PART_PROPERTIES: &[&str] = &[
    "partId", "blobId", "size", "headers", "name", "type", "charset", "disposition", "cid", "language",
    "location", "subParts",
];

pub const DEFAULT_BODY_PROPERTIES: &[&str] = &[
    "partId", "blobId", "size", "name", "type", "charset", "disposition", "cid", "language", "location",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Form {
    Raw,
    Text,
    Addresses,
    GroupedAddresses,
    MessageIds,
    Date,
    Urls,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeaderProp {
    pub name: String,
    pub form: Form,
    pub all: bool,
}

pub type HeaderList = Vec<(String, String)>;

const RFC5322_HEADERS: &[&str] = &[
    "date", "from", "sender", "reply-to", "to", "cc", "bcc", "message-id", "in-reply-to", "references",
    "subject", "comments", "keywords", "resent-date", "resent-from", "resent-sender", "resent-reply-to",
    "resent-to", "resent-cc", "resent-bcc", "resent-message-id", "return-path", "received",
];
const RFC2369_HEADERS: &[&str] =
    &["list-help", "list-unsubscribe", "list-subscribe", "list-post", "list-owner", "list-archive"];

fn form_allowed(lower_name: &str, form: Form) -> bool {
    let defined = RFC5322_HEADERS.contains(&lower_name) || RFC2369_HEADERS.contains(&lower_name);
    if !defined {
        return true;
    }
    match form {
        Form::Raw => true,
        Form::Text => matches!(lower_name, "subject" | "comments" | "keywords"),
        Form::Addresses | Form::GroupedAddresses => matches!(
            lower_name,
            "from" | "sender" | "reply-to" | "to" | "cc" | "bcc" | "resent-from" | "resent-sender"
                | "resent-reply-to" | "resent-to" | "resent-cc" | "resent-bcc"
        ),
        Form::MessageIds => {
            matches!(lower_name, "message-id" | "in-reply-to" | "references" | "resent-message-id")
        }
        Form::Date => matches!(lower_name, "date" | "resent-date"),
        Form::Urls => RFC2369_HEADERS.contains(&lower_name),
    }
}

/// Parses a `header:Name[:asForm][:all]` property name.
pub fn parse_header_property(prop: &str) -> Result<HeaderProp, String> {
    let rest = prop
        .strip_prefix("header:")
        .ok_or_else(|| format!("{} is not a header property", prop))?;
    let mut pieces = rest.split(':');
    let name = pieces.next().unwrap_or_default();
    if name.is_empty() || !name.bytes().all(|b| (33..=126).contains(&b)) {
        return Err(format!("{} does not name a header field", prop));
    }
    let mut form = None;
    let mut all = false;
    for piece in pieces {
        if all {
            return Err(format!("{} has a suffix after :all", prop));
        }
        if piece == "all" {
            all = true;
        } else if form.is_none() {
            form = Some(match piece {
                "asRaw" => Form::Raw,
                "asText" => Form::Text,
                "asAddresses" => Form::Addresses,
                "asGroupedAddresses" => Form::GroupedAddresses,
                "asMessageIds" => Form::MessageIds,
                "asDate" => Form::Date,
                "asURLs" => Form::Urls,
                other => return Err(format!("{} has an unknown form {}", prop, other)),
            });
        } else {
            return Err(format!("{} has a suffix it cannot have", prop));
        }
    }
    let form = form.unwrap_or(Form::Raw);
    if !form_allowed(&name.to_ascii_lowercase(), form) {
        return Err(format!("{} cannot be read in that form", prop));
    }
    Ok(HeaderProp { name: name.to_string(), form, all })
}

/// Splits a header block into its fields. A value is the raw text after the
/// colon, folding included, without the terminating line break.
pub fn parse_header_block(block: &str) -> HeaderList {
    let mut fields: HeaderList = Vec::new();
    for line in block.split("\r\n").flat_map(|l| l.split('\n')) {
        if line.is_empty() {
            break;
        }
        if line.starts_with([' ', '\t']) {
            if let Some((_, value)) = fields.last_mut() {
                value.push_str("\r\n");
                value.push_str(line);
            }
            continue;
        }
        if let Some((name, value)) = line.split_once(':') {
            fields.push((name.to_string(), value.replace('\0', "")));
        }
    }
    fields
}

fn parse_one(name: &str, raw: &str, form: Form) -> Option<HeaderValue<'static>> {
    let key = || HeaderName::from(name.to_string());
    let parser = match form {
        Form::Text => MessageParser::new().header_text(key()),
        Form::Addresses | Form::GroupedAddresses => MessageParser::new().header_address(key()),
        Form::Date => MessageParser::new().header_date(key()),
        _ => return None,
    };
    let source = format!("{}:{}\r\n\r\n", name, raw);
    let message = parser.parse(source.as_bytes())?;
    Some(message.header(key())?.clone().into_owned())
}

fn unfold(raw: &str) -> String {
    raw.replace("\r\n", "").replace('\n', "").trim_start_matches(' ').to_string()
}

fn email_address(name: Option<&str>, address: Option<&str>) -> Value {
    json!({
        "name": name.map(str::trim).filter(|n| !n.is_empty()),
        "email": address.unwrap_or_default().trim(),
    })
}

fn urls(raw: &str) -> Value {
    let mut found = Vec::new();
    let mut rest = unfold(raw);
    while let Some(open) = rest.find('<') {
        let Some(len) = rest[open + 1..].find('>') else { break };
        let url = rest[open + 1..open + 1 + len].trim().to_string();
        if !url.is_empty() {
            found.push(Value::String(url));
        }
        rest = rest[open + 2 + len..].to_string();
    }
    if found.is_empty() {
        Value::Null
    } else {
        Value::Array(found)
    }
}

fn form_value(name: &str, raw: &str, form: Form) -> Value {
    match form {
        Form::Raw => json!(raw),
        Form::Text => match parse_one(name, raw, form) {
            Some(HeaderValue::Text(text)) => json!(text.trim()),
            _ => json!(unfold(raw).trim()),
        },
        Form::Addresses => match parse_one(name, raw, form) {
            Some(HeaderValue::Address(Address::List(list))) => Value::Array(
                list.iter().map(|a| email_address(a.name.as_deref(), a.address.as_deref())).collect(),
            ),
            Some(HeaderValue::Address(Address::Group(groups))) => Value::Array(
                groups
                    .iter()
                    .flat_map(|g| g.addresses.iter())
                    .map(|a| email_address(a.name.as_deref(), a.address.as_deref()))
                    .collect(),
            ),
            _ => json!([]),
        },
        Form::GroupedAddresses => match parse_one(name, raw, form) {
            Some(HeaderValue::Address(Address::List(list))) => json!([{
                "name": Value::Null,
                "addresses": list
                    .iter()
                    .map(|a| email_address(a.name.as_deref(), a.address.as_deref()))
                    .collect::<Vec<_>>(),
            }]),
            Some(HeaderValue::Address(Address::Group(groups))) => Value::Array(
                groups
                    .iter()
                    .map(|g| {
                        json!({
                            "name": g.name.as_deref().map(str::trim).filter(|n| !n.is_empty()),
                            "addresses": g.addresses
                                .iter()
                                .map(|a| email_address(a.name.as_deref(), a.address.as_deref()))
                                .collect::<Vec<_>>(),
                        })
                    })
                    .collect(),
            ),
            _ => json!([]),
        },
        Form::MessageIds => {
            let ids = crate::smtp::reply_thread::message_ids(raw);
            if ids.is_empty() {
                Value::Null
            } else {
                json!(ids)
            }
        }
        Form::Date => match parse_one(name, raw, form) {
            Some(HeaderValue::DateTime(date)) => json!(date.to_rfc3339()),
            _ => Value::Null,
        },
        Form::Urls => urls(raw),
    }
}

/// The value of a `header:` property, from the fields of one entity.
pub fn header_property_value(fields: &HeaderList, prop: &HeaderProp) -> Value {
    let mut values = fields
        .iter()
        .filter(|(name, _)| name.trim().eq_ignore_ascii_case(&prop.name))
        .map(|(name, raw)| form_value(name.trim(), raw, prop.form));
    if prop.all {
        Value::Array(values.collect())
    } else {
        values.next_back().unwrap_or(Value::Null)
    }
}

pub fn headers_value(fields: &HeaderList) -> Value {
    Value::Array(fields.iter().map(|(name, value)| json!({"name": name, "value": value})).collect())
}

#[derive(Debug, Clone, Default)]
pub struct GetOptions {
    pub properties: Option<Vec<String>>,
    pub body_properties: Option<Vec<String>>,
    pub fetch_text: bool,
    pub fetch_html: bool,
    pub fetch_all: bool,
    pub max_body_value_bytes: usize,
}

impl GetOptions {
    pub fn wants(&self, name: &str) -> bool {
        match &self.properties {
            Some(list) => list.iter().any(|p| p == name),
            None => DEFAULT_PROPERTIES.contains(&name),
        }
    }

    pub fn header_props(&self) -> Vec<(String, HeaderProp)> {
        self.properties
            .iter()
            .flatten()
            .filter_map(|p| parse_header_property(p).ok().map(|h| (p.clone(), h)))
            .collect()
    }

    pub fn fetches_values(&self) -> bool {
        self.fetch_text || self.fetch_html || self.fetch_all
    }

    /// Whether the headers of the individual body parts are asked for.
    pub fn wants_part_headers(&self) -> bool {
        self.body_properties
            .iter()
            .flatten()
            .any(|p| p == "headers" || p.starts_with("header:"))
    }
}

fn string_list(args: &Value, key: &str) -> Result<Option<Vec<String>>, MethodError> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Array(items)) => items
            .iter()
            .map(|v| {
                v.as_str()
                    .map(str::to_string)
                    .ok_or_else(|| MethodError::invalid_args(format!("{} must hold strings", key)))
            })
            .collect::<Result<Vec<_>, _>>()
            .map(Some),
        Some(_) => Err(MethodError::invalid_args(format!("{} must be an array of strings", key))),
    }
}

fn flag(args: &Value, key: &str) -> Result<bool, MethodError> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(false),
        Some(Value::Bool(b)) => Ok(*b),
        Some(_) => Err(MethodError::invalid_args(format!("{} must be a boolean", key))),
    }
}

/// Reads the arguments of Email/get. The ids come back as `None` when the
/// client asked for every email, and each id appears once.
pub fn parse_get_args(args: &Value) -> Result<(Option<Vec<String>>, GetOptions), MethodError> {
    let ids = match args.get("ids") {
        Some(Value::Null) => None,
        Some(Value::Array(_)) => {
            let mut seen = std::collections::HashSet::new();
            let ids = string_list(args, "ids")?.unwrap_or_default();
            Some(ids.into_iter().filter(|id| seen.insert(id.clone())).collect())
        }
        Some(_) => return Err(MethodError::invalid_args("ids must be an array of ids or null")),
        None => return Err(MethodError::invalid_args("ids is required")),
    };
    let properties = string_list(args, "properties")?;
    if let Some(list) = &properties {
        for p in list {
            if EMAIL_PROPERTIES.contains(&p.as_str()) {
                continue;
            }
            if p.starts_with("header:") {
                parse_header_property(p).map_err(MethodError::invalid_args)?;
            } else {
                return Err(MethodError::invalid_args(format!("unknown property: {}", p)));
            }
        }
    }
    let body_properties = string_list(args, "bodyProperties")?;
    if let Some(list) = &body_properties {
        for p in list {
            if BODY_PART_PROPERTIES.contains(&p.as_str()) {
                continue;
            }
            if p.starts_with("header:") {
                parse_header_property(p).map_err(MethodError::invalid_args)?;
            } else {
                return Err(MethodError::invalid_args(format!("unknown body property: {}", p)));
            }
        }
    }
    let max_body_value_bytes = match args.get("maxBodyValueBytes") {
        None | Some(Value::Null) => 0,
        Some(v) => v
            .as_u64()
            .ok_or_else(|| MethodError::invalid_args("maxBodyValueBytes must be an unsigned integer"))?
            .min(usize::MAX as u64) as usize,
    };
    Ok((
        ids,
        GetOptions {
            properties,
            body_properties,
            fetch_text: flag(args, "fetchTextBodyValues")?,
            fetch_html: flag(args, "fetchHTMLBodyValues")?,
            fetch_all: flag(args, "fetchAllBodyValues")?,
            max_body_value_bytes,
        },
    ))
}

/// One EmailBodyPart.
#[derive(Debug, Clone, Default)]
pub struct Part {
    pub part_id: Option<String>,
    pub blob_id: Option<String>,
    pub size: i64,
    pub headers: HeaderList,
    pub name: Option<String>,
    pub content_type: String,
    pub charset: Option<String>,
    pub disposition: Option<String>,
    pub cid: Option<String>,
    pub sub_parts: Vec<Part>,
}

impl Part {
    pub fn is_multipart(&self) -> bool {
        self.content_type.starts_with("multipart/")
    }

    /// The part as the client asked to see it. Only a body structure keeps
    /// the sub parts of a multipart.
    pub fn project(&self, body_properties: &Option<Vec<String>>, with_sub_parts: bool) -> Value {
        let mut out = serde_json::Map::new();
        let default: Vec<String>;
        let wanted: &[String] = match body_properties {
            Some(list) => list,
            None => {
                default = DEFAULT_BODY_PROPERTIES.iter().map(|p| p.to_string()).collect();
                &default
            }
        };
        for prop in wanted {
            let value = match prop.as_str() {
                "partId" => json!(self.part_id),
                "blobId" => json!(self.blob_id),
                "size" => json!(self.size),
                "headers" => headers_value(&self.headers),
                "name" => json!(self.name),
                "type" => json!(self.content_type),
                "charset" => json!(self.charset),
                "disposition" => json!(self.disposition),
                "cid" => json!(self.cid),
                "language" | "location" => Value::Null,
                "subParts" => continue,
                other => match parse_header_property(other) {
                    Ok(h) => header_property_value(&self.headers, &h),
                    Err(_) => continue,
                },
            };
            out.insert(prop.clone(), value);
        }
        if with_sub_parts && self.is_multipart() {
            out.insert(
                "subParts".to_string(),
                Value::Array(self.sub_parts.iter().map(|p| p.project(body_properties, true)).collect()),
            );
        }
        Value::Object(out)
    }
}

pub struct Bodies<'a> {
    pub text: Vec<&'a Part>,
    pub html: Vec<&'a Part>,
    pub attachments: Vec<&'a Part>,
}

fn is_inline_media_type(t: &str) -> bool {
    t.starts_with("image/") || t.starts_with("audio/") || t.starts_with("video/")
}

/// Splits a body structure into the parts to show as the body and the
/// attachments, with the algorithm RFC 8621 section 4.1.4 suggests.
pub fn derive_bodies(root: &Part) -> Bodies<'_> {
    let mut bodies = Bodies { text: Vec::new(), html: Vec::new(), attachments: Vec::new() };
    parse_structure(std::slice::from_ref(root), "mixed", false, true, true, &mut bodies);
    bodies
}

fn parse_structure<'a>(
    parts: &'a [Part],
    multipart_type: &str,
    in_alternative: bool,
    mut text_on: bool,
    mut html_on: bool,
    out: &mut Bodies<'a>,
) {
    let text_length = out.text.len();
    let html_length = out.html.len();
    for (i, part) in parts.iter().enumerate() {
        let t = part.content_type.as_str();
        let is_inline = part.disposition.as_deref() != Some("attachment")
            && (t == "text/plain" || t == "text/html" || is_inline_media_type(t))
            && (i == 0
                || (multipart_type != "related" && (is_inline_media_type(t) || part.name.is_none())));
        if part.is_multipart() {
            let sub_type = t.split_once('/').map_or("", |(_, s)| s);
            parse_structure(
                &part.sub_parts,
                sub_type,
                in_alternative || sub_type == "alternative",
                text_on,
                html_on,
                out,
            );
        } else if is_inline {
            if multipart_type == "alternative" {
                match t {
                    "text/plain" => out.text.push(part),
                    "text/html" => out.html.push(part),
                    _ => out.attachments.push(part),
                }
                continue;
            } else if in_alternative {
                if t == "text/plain" {
                    html_on = false;
                }
                if t == "text/html" {
                    text_on = false;
                }
            }
            if text_on {
                out.text.push(part);
            }
            if html_on {
                out.html.push(part);
            }
            if (!text_on || !html_on) && is_inline_media_type(t) {
                out.attachments.push(part);
            }
        } else {
            out.attachments.push(part);
        }
    }
    if multipart_type == "alternative" && text_on && html_on {
        if text_length == out.text.len() && html_length != out.html.len() {
            let extra: Vec<&Part> = out.html[html_length..].to_vec();
            out.text.extend(extra);
        }
        if html_length == out.html.len() && text_length != out.text.len() {
            let extra: Vec<&Part> = out.text[text_length..].to_vec();
            out.html.extend(extra);
        }
    }
}

/// Lines end in a single LF in a body value (RFC 8621 section 4.1.4).
pub fn normalize_line_ends(text: &str) -> String {
    text.replace("\r\n", "\n")
}

/// Cuts a body value to at most `max` octets on a character boundary, and
/// not inside a tag when it is HTML.
pub fn truncate_value(value: &str, max: usize, is_html: bool) -> (String, bool) {
    if max == 0 || value.len() <= max {
        return (value.to_string(), false);
    }
    let mut end = max;
    while end > 0 && !value.is_char_boundary(end) {
        end -= 1;
    }
    if is_html {
        let head = &value[..end];
        if let Some(open) = head.rfind('<') {
            if !head[open..].contains('>') {
                end = open;
            }
        }
    }
    (value[..end].to_string(), true)
}

/// The `Date` form of a stored timestamp, in UTC.
pub fn utc_date(stored: &str) -> Option<String> {
    let parsed = chrono::DateTime::parse_from_rfc3339(stored)
        .ok()
        .or_else(|| crate::imap::server::parse_datetime_lenient(stored).map(|d| d.fixed_offset()))?;
    Some(parsed.with_timezone(&chrono::Utc).to_rfc3339_opts(chrono::SecondsFormat::Secs, true))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn leaf(id: &str, t: &str, disposition: Option<&str>, name: Option<&str>) -> Part {
        Part {
            part_id: Some(id.to_string()),
            content_type: t.to_string(),
            disposition: disposition.map(str::to_string),
            name: name.map(str::to_string),
            ..Part::default()
        }
    }

    fn multi(t: &str, sub_parts: Vec<Part>) -> Part {
        Part { content_type: t.to_string(), sub_parts, ..Part::default() }
    }

    fn ids(parts: &[&Part]) -> Vec<String> {
        parts.iter().map(|p| p.part_id.clone().unwrap()).collect()
    }

    #[test]
    fn header_property_names_and_forms() {
        let p = parse_header_property("header:List-Unsubscribe:asURLs:all").unwrap();
        assert_eq!(p, HeaderProp { name: "List-Unsubscribe".into(), form: Form::Urls, all: true });
        assert_eq!(parse_header_property("header:subject").unwrap().form, Form::Raw);
        assert_eq!(parse_header_property("header:X-Custom:asText").unwrap().form, Form::Text);
        for bad in [
            "header:",
            "header:From:asDate",
            "header:Date:asAddresses",
            "header:From:asText",
            "header:Subject:asNothing",
            "header:Subject:all:asText",
            "header:Subject:asText:asRaw",
            "header:Sub ject",
            "header:Subject:all:all",
        ] {
            assert!(parse_header_property(bad).is_err(), "{}", bad);
        }
    }

    #[test]
    fn header_blocks_keep_raw_values_and_folds() {
        let fields = parse_header_block("Subject: Hello\r\n  there\r\nX-A:b\r\n\r\nbody: not a header");
        assert_eq!(fields.len(), 2);
        assert_eq!(fields[0], ("Subject".to_string(), " Hello\r\n  there".to_string()));
        assert_eq!(fields[1], ("X-A".to_string(), "b".to_string()));
    }

    #[test]
    fn header_forms_follow_the_rfc() {
        let fields = parse_header_block(concat!(
            "Subject: =?UTF-8?Q?Caf=C3=A9?= menu\r\n",
            "To: \"Alice A\" <alice@example.test>, Team: bob@example.test, carol@example.test;\r\n",
            "Message-ID: <one@example.test>\r\n",
            "Date: Thu, 21 May 2026 10:00:00 +0200\r\n",
            "List-Unsubscribe: <mailto:leave@example.test>, <https://example.test/u>\r\n",
            "X-Tag: first\r\n",
            "X-Tag: second\r\n",
        ));
        let get = |p: &str| header_property_value(&fields, &parse_header_property(p).unwrap());
        assert_eq!(get("header:Subject"), json!(" =?UTF-8?Q?Caf=C3=A9?= menu"));
        assert_eq!(get("header:subject:asText"), json!("Café menu"));
        assert_eq!(
            get("header:To:asAddresses"),
            json!([
                {"name": "Alice A", "email": "alice@example.test"},
                {"name": null, "email": "bob@example.test"},
                {"name": null, "email": "carol@example.test"},
            ])
        );
        assert_eq!(get("header:To:asGroupedAddresses")[1]["name"], json!("Team"));
        assert_eq!(get("header:Message-ID:asMessageIds"), json!(["one@example.test"]));
        assert_eq!(get("header:Date:asDate"), json!("2026-05-21T10:00:00+02:00"));
        assert_eq!(
            get("header:list-unsubscribe:asURLs"),
            json!(["mailto:leave@example.test", "https://example.test/u"])
        );
        assert_eq!(get("header:X-Tag"), json!(" second"));
        assert_eq!(get("header:X-Tag:all"), json!([" first", " second"]));
        assert_eq!(get("header:X-Missing"), Value::Null);
        assert_eq!(get("header:X-Missing:all"), json!([]));
        assert_eq!(get("header:Cc:asAddresses"), Value::Null);
    }

    #[test]
    fn get_arguments_are_checked() {
        let (ids, options) = parse_get_args(&json!({
            "ids": ["a", "b", "a"],
            "properties": ["subject", "header:X-Y:asText"],
            "bodyProperties": ["partId", "header:Content-Type"],
            "fetchHTMLBodyValues": true,
            "maxBodyValueBytes": 12,
        }))
        .unwrap();
        assert_eq!(ids, Some(vec!["a".to_string(), "b".to_string()]));
        assert!(options.fetch_html && !options.fetch_text && !options.fetch_all);
        assert_eq!(options.max_body_value_bytes, 12);
        assert!(options.wants("subject") && !options.wants("from"));
        assert_eq!(parse_get_args(&json!({"ids": null})).unwrap().0, None);
        for bad in [
            json!({}),
            json!({"ids": "a"}),
            json!({"ids": [1]}),
            json!({"ids": [], "properties": ["nope"]}),
            json!({"ids": [], "properties": "subject"}),
            json!({"ids": [], "properties": ["header:From:asDate"]}),
            json!({"ids": [], "bodyProperties": ["from"]}),
            json!({"ids": [], "fetchTextBodyValues": "yes"}),
            json!({"ids": [], "maxBodyValueBytes": -1}),
        ] {
            let err = parse_get_args(&bad).err().unwrap_or_else(|| panic!("accepted {}", bad));
            assert_eq!(err.kind, "invalidArguments", "{}", bad);
        }
    }

    #[test]
    fn default_properties_leave_out_the_structure_and_headers() {
        let (_, options) = parse_get_args(&json!({"ids": []})).unwrap();
        assert!(options.wants("bodyValues") && options.wants("attachments"));
        assert!(!options.wants("bodyStructure") && !options.wants("headers"));
    }

    #[test]
    fn a_lone_text_part_is_both_the_text_and_the_html_body() {
        let part = leaf("1", "text/plain", None, None);
        let bodies = derive_bodies(&part);
        assert_eq!(ids(&bodies.text), ["1"]);
        assert_eq!(ids(&bodies.html), ["1"]);
        assert!(bodies.attachments.is_empty());
    }

    #[test]
    fn mixed_bodies_keep_attachments_apart() {
        let root = multi(
            "multipart/mixed",
            vec![
                leaf("1", "text/html", None, None),
                leaf("2", "application/pdf", Some("attachment"), Some("a.pdf")),
                leaf("3", "image/png", Some("attachment"), Some("b.png")),
            ],
        );
        let bodies = derive_bodies(&root);
        assert_eq!(ids(&bodies.text), ["1"]);
        assert_eq!(ids(&bodies.html), ["1"]);
        assert_eq!(ids(&bodies.attachments), ["2", "3"]);
    }

    #[test]
    fn images_after_the_body_of_a_related_part_are_attachments() {
        let root = multi(
            "multipart/mixed",
            vec![
                multi(
                    "multipart/related",
                    vec![leaf("1.1", "text/html", None, None), leaf("1.2", "image/png", Some("inline"), Some("c.png"))],
                ),
                leaf("2", "application/pdf", Some("attachment"), Some("a.pdf")),
            ],
        );
        let bodies = derive_bodies(&root);
        assert_eq!(ids(&bodies.html), ["1.1"]);
        assert_eq!(ids(&bodies.attachments), ["1.2", "2"]);
    }

    #[test]
    fn alternatives_pick_their_own_version() {
        let root = multi(
            "multipart/alternative",
            vec![leaf("1", "text/plain", None, None), leaf("2", "text/html", None, None)],
        );
        let bodies = derive_bodies(&root);
        assert_eq!(ids(&bodies.text), ["1"]);
        assert_eq!(ids(&bodies.html), ["2"]);
    }

    #[test]
    fn parts_project_to_the_requested_properties() {
        let mut part = leaf("2", "image/png", Some("inline"), Some("c.png"));
        part.blob_id = Some("blob".into());
        part.size = 9;
        part.cid = Some("c@example.test".into());
        part.headers = parse_header_block("Content-Type: image/png\r\nContent-ID: <c@example.test>\r\n");
        let default = part.project(&None, false);
        assert_eq!(default["partId"], "2");
        assert_eq!(default["language"], Value::Null);
        assert!(default.get("headers").is_none());
        let picked = part.project(
            &Some(vec!["size".into(), "headers".into(), "header:Content-ID:asMessageIds".into()]),
            false,
        );
        assert_eq!(picked["size"], 9);
        assert_eq!(picked["headers"][1]["name"], "Content-ID");
        assert_eq!(picked["header:Content-ID:asMessageIds"], json!(["c@example.test"]));
        assert_eq!(picked.as_object().unwrap().len(), 3);

        let root = multi("multipart/mixed", vec![part]);
        let whole = root.project(&None, true);
        assert_eq!(whole["subParts"][0]["name"], "c.png");
        assert!(root.project(&None, false).get("subParts").is_none());
    }

    #[test]
    fn body_values_are_cut_on_boundaries() {
        assert_eq!(truncate_value("hello", 0, false), ("hello".to_string(), false));
        assert_eq!(truncate_value("hello", 5, false), ("hello".to_string(), false));
        assert_eq!(truncate_value("hello", 3, false), ("hel".to_string(), true));
        assert_eq!(truncate_value("aé", 2, false), ("a".to_string(), true));
        assert_eq!(
            truncate_value("<p>hi <a href=\"https://example.test\">x</a></p>", 12, true),
            ("<p>hi ".to_string(), true)
        );
        assert_eq!(normalize_line_ends("a\r\nb\rc\n"), "a\nb\rc\n");
    }

    #[test]
    fn stored_dates_become_utc_dates() {
        assert_eq!(utc_date("2026-05-21T12:00:00+02:00").as_deref(), Some("2026-05-21T10:00:00Z"));
        assert_eq!(utc_date("2026-05-21T10:00:00.250Z").as_deref(), Some("2026-05-21T10:00:00Z"));
        assert_eq!(utc_date("Thu, 21 May 2026 10:00:00 +0000").as_deref(), Some("2026-05-21T10:00:00Z"));
        assert_eq!(utc_date("not a date"), None);
    }
}
