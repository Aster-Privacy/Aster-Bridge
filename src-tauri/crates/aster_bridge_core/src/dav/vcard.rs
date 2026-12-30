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
use std::collections::HashMap;

use serde_json::{Map, Value};

use super::vcard_links;

const FOLD_WIDTH: usize = 73;
const STANDARD_PRONOUNS_PROPERTIES: &[&str] = &["PRONOUNS", "X-PRONOUNS"];
const BRIDGE_PRONOUNS_PROPERTY: &str = "X-ASTER-PRONOUNS";

pub struct VCardProperty {
    pub group: Option<String>,
    pub name: String,
    pub params: Vec<(String, String)>,
    pub value: String,
}

impl VCardProperty {
    pub fn types(&self) -> Vec<String> {
        self.params
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case("TYPE"))
            .flat_map(|(_, v)| v.split(','))
            .map(|v| v.trim().trim_matches('"').to_lowercase())
            .filter(|v| !v.is_empty())
            .collect()
    }

    pub fn raw_types(&self) -> Vec<String> {
        self.params
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case("TYPE"))
            .flat_map(|(_, v)| v.split(','))
            .map(|v| v.trim().trim_matches('"').to_string())
            .filter(|v| !v.is_empty())
            .collect()
    }

    pub fn param(&self, key: &str) -> Option<String> {
        self.params
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(key))
            .map(|(_, v)| v.trim().trim_matches('"').to_string())
            .filter(|v| !v.is_empty())
    }
}

fn escape_value(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            ',' => out.push_str("\\,"),
            ';' => out.push_str("\\;"),
            '\n' => out.push_str("\\n"),
            '\r' => {}
            _ => out.push(ch),
        }
    }
    out
}

fn unescape_value(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    let mut chars = value.chars();
    while let Some(ch) = chars.next() {
        if ch != '\\' {
            out.push(ch);
            continue;
        }
        match chars.next() {
            Some('n') | Some('N') => out.push('\n'),
            Some(other) => out.push(other),
            None => out.push('\\'),
        }
    }
    out
}

fn split_unescaped(value: &str, separator: char) -> Vec<String> {
    let mut parts = Vec::new();
    let mut current = String::new();
    let mut escaped = false;
    for ch in value.chars() {
        if escaped {
            current.push('\\');
            current.push(ch);
            escaped = false;
        } else if ch == '\\' {
            escaped = true;
        } else if ch == separator {
            parts.push(current.clone());
            current.clear();
        } else {
            current.push(ch);
        }
    }
    if escaped {
        current.push('\\');
    }
    parts.push(current);
    parts
}

fn fold_line(line: &str, out: &mut String) {
    let mut width = 0usize;
    let mut first = true;
    for ch in line.chars() {
        let len = ch.len_utf8();
        if width + len > FOLD_WIDTH && !first {
            out.push_str("\r\n ");
            width = 1;
        }
        out.push(ch);
        width += len;
        first = false;
    }
    out.push_str("\r\n");
}

fn unfold(text: &str) -> Vec<String> {
    let mut lines: Vec<String> = Vec::new();
    for raw in text.split('\n') {
        let line = raw.strip_suffix('\r').unwrap_or(raw);
        if line.starts_with(' ') || line.starts_with('\t') {
            if let Some(last) = lines.last_mut() {
                last.push_str(&line[1..]);
                continue;
            }
        }
        lines.push(line.to_string());
    }
    lines
}

fn parse_params(raw: &str) -> Vec<(String, String)> {
    let mut params = Vec::new();
    let mut current = String::new();
    let mut in_quotes = false;
    let mut segments = Vec::new();
    for ch in raw.chars() {
        match ch {
            '"' => {
                in_quotes = !in_quotes;
                current.push(ch);
            }
            ';' if !in_quotes => {
                segments.push(current.clone());
                current.clear();
            }
            _ => current.push(ch),
        }
    }
    segments.push(current);

    for segment in segments {
        if segment.is_empty() {
            continue;
        }
        match segment.split_once('=') {
            Some((key, value)) => params.push((
                key.trim().to_uppercase(),
                value.trim().trim_matches('"').to_string(),
            )),
            None => params.push(("TYPE".to_string(), segment.trim().to_string())),
        }
    }
    params
}

pub fn parse_properties(text: &str) -> Vec<VCardProperty> {
    let mut properties = Vec::new();
    for line in unfold(text) {
        if line.trim().is_empty() {
            continue;
        }
        let Some(colon) = find_value_colon(&line) else {
            continue;
        };
        let (head, value) = line.split_at(colon);
        let value = &value[1..];
        let mut head_parts = head.splitn(2, ';');
        let raw_name = head_parts.next().unwrap_or("");
        let params = head_parts.next().map(parse_params).unwrap_or_default();
        let name = raw_name
            .rsplit('.')
            .next()
            .unwrap_or(raw_name)
            .trim()
            .to_uppercase();
        let group = raw_name
            .rsplit_once('.')
            .map(|(prefix, _)| prefix.trim().to_lowercase())
            .filter(|prefix| !prefix.is_empty());

        properties.push(VCardProperty {
            group,
            name,
            params,
            value: value.to_string(),
        });
    }
    properties
}

fn find_value_colon(line: &str) -> Option<usize> {
    let mut in_quotes = false;
    for (index, ch) in line.char_indices() {
        match ch {
            '"' => in_quotes = !in_quotes,
            ':' if !in_quotes => return Some(index),
            _ => {}
        }
    }
    None
}

pub fn extract_uid(text: &str) -> Option<String> {
    parse_properties(text)
        .into_iter()
        .find(|p| p.name == "UID")
        .map(|p| unescape_value(&p.value).trim().to_string())
        .filter(|v| !v.is_empty())
}

fn string_field<'a>(contact: &'a Value, key: &str) -> &'a str {
    contact.get(key).and_then(|v| v.as_str()).unwrap_or("")
}

fn entries<'a>(contact: &'a Value, key: &str) -> &'a [Value] {
    contact
        .get(key)
        .and_then(|v| v.as_array())
        .map(|v| v.as_slice())
        .unwrap_or(&[])
}

fn param_list_value(raw: &str) -> String {
    raw.split(',')
        .filter_map(|item| {
            let cleaned: String = item
                .chars()
                .filter(|c| !c.is_control() && *c != '"')
                .collect();
            let cleaned = cleaned.trim();
            if cleaned.is_empty() {
                None
            } else if cleaned.contains([';', ':']) {
                Some(format!("\"{}\"", cleaned))
            } else {
                Some(cleaned.to_string())
            }
        })
        .collect::<Vec<_>>()
        .join(",")
}

fn push_property(out: &mut String, name: &str, params: &[(&str, &str)], value: &str) {
    if value.is_empty() {
        return;
    }
    let mut line = String::from(name);
    for (key, param_value) in params {
        let safe_value = param_list_value(param_value);
        if safe_value.is_empty() {
            continue;
        }
        line.push(';');
        line.push_str(key);
        line.push('=');
        line.push_str(&safe_value);
    }
    line.push(':');
    line.push_str(value);
    fold_line(&line, out);
}

fn address_value(address: &Value) -> String {
    let field = |key: &str| escape_value(address.get(key).and_then(|v| v.as_str()).unwrap_or(""));
    let parts = [
        String::new(),
        String::new(),
        field("street"),
        field("city"),
        field("state"),
        field("postal_code"),
        field("country"),
    ];
    if parts.iter().all(|p| p.is_empty()) {
        return String::new();
    }
    parts.join(";")
}

fn display_name(contact: &Value) -> String {
    let first = string_field(contact, "first_name").trim().to_string();
    let last = string_field(contact, "last_name").trim().to_string();
    let full = format!("{} {}", first, last).trim().to_string();
    if !full.is_empty() {
        return full;
    }
    fallback_display_name(contact)
}

fn fallback_display_name(contact: &Value) -> String {
    for key in ["nickname", "company"] {
        let candidate = string_field(contact, key).trim();
        if !candidate.is_empty() {
            return candidate.to_string();
        }
    }
    let emails = entries(contact, "emails");
    if let Some(first_email) = emails.first().and_then(|v| v.as_str()) {
        return first_email.to_string();
    }
    "Unnamed".to_string()
}

pub fn contact_to_vcard(uid: &str, contact: &Value, revision: &str) -> String {
    let mut out = String::new();
    out.push_str("BEGIN:VCARD\r\nVERSION:3.0\r\n");
    push_property(&mut out, "PRODID", &[], "-//Aster//Aster Bridge//EN");
    push_property(&mut out, "UID", &[], &escape_value(uid));
    push_property(&mut out, "FN", &[], &escape_value(&display_name(contact)));

    let name_value = [
        escape_value(string_field(contact, "last_name")),
        escape_value(string_field(contact, "first_name")),
        escape_value(string_field(contact, "middle_name")),
        escape_value(string_field(contact, "title")),
        escape_value(string_field(contact, "name_suffix")),
    ]
    .join(";");
    push_property(&mut out, "N", &[], &name_value);

    push_property(
        &mut out,
        "NICKNAME",
        &[],
        &escape_value(string_field(contact, "nickname")),
    );

    let email_entries = entries(contact, "email_entries");
    if email_entries.is_empty() {
        for email in entries(contact, "emails") {
            if let Some(email) = email.as_str() {
                push_property(
                    &mut out,
                    "EMAIL",
                    &[("TYPE", "INTERNET")],
                    &escape_value(email),
                );
            }
        }
    } else {
        for entry in email_entries {
            let value = string_field(entry, "value");
            let entry_type = string_field(entry, "type").to_uppercase();
            let type_param = if entry_type.is_empty() {
                "INTERNET".to_string()
            } else {
                format!("INTERNET,{}", entry_type)
            };
            push_property(
                &mut out,
                "EMAIL",
                &[("TYPE", type_param.as_str())],
                &escape_value(value),
            );
        }
    }

    let phone_entries = entries(contact, "phone_entries");
    if phone_entries.is_empty() {
        push_property(
            &mut out,
            "TEL",
            &[("TYPE", "CELL")],
            &escape_value(string_field(contact, "phone")),
        );
    } else {
        for entry in phone_entries {
            let entry_type = match string_field(entry, "type") {
                "mobile" => "CELL",
                "home" => "HOME",
                "work" => "WORK",
                "fax" => "FAX",
                "pager" => "PAGER",
                _ => "OTHER",
            };
            push_property(
                &mut out,
                "TEL",
                &[("TYPE", entry_type)],
                &escape_value(string_field(entry, "value")),
            );
        }
    }

    let company = string_field(contact, "company");
    let department = string_field(contact, "department");
    if !company.is_empty() || !department.is_empty() {
        let org = format!("{};{}", escape_value(company), escape_value(department));
        push_property(&mut out, "ORG", &[], &org);
    }
    push_property(
        &mut out,
        "TITLE",
        &[],
        &escape_value(string_field(contact, "job_title")),
    );
    push_property(
        &mut out,
        "ROLE",
        &[],
        &escape_value(string_field(contact, "role")),
    );

    let address_entries = entries(contact, "address_entries");
    if address_entries.is_empty() {
        if let Some(address) = contact.get("address") {
            push_property(
                &mut out,
                "ADR",
                &[("TYPE", "HOME")],
                &address_value(address),
            );
        }
    } else {
        for entry in address_entries {
            let entry_type = string_field(entry, "type").to_uppercase();
            let entry_type = if entry_type.is_empty() {
                "OTHER".to_string()
            } else {
                entry_type
            };
            push_property(
                &mut out,
                "ADR",
                &[("TYPE", entry_type.as_str())],
                &address_value(entry),
            );
        }
    }

    push_property(
        &mut out,
        "BDAY",
        &[],
        &escape_value(string_field(contact, "birthday")),
    );

    for entry in entries(contact, "date_entries") {
        let value = escape_value(string_field(entry, "value"));
        if value.is_empty() {
            continue;
        }
        let label = string_field(entry, "type").to_uppercase();
        if label == "ANNIVERSARY" {
            push_property(&mut out, "ANNIVERSARY", &[], &value);
        } else {
            push_property(
                &mut out,
                "X-ASTER-DATE",
                &[("TYPE", label.as_str())],
                &value,
            );
        }
    }

    let websites = entries(contact, "websites");
    if websites.is_empty() {
        if let Some(link) = contact
            .get("social_links")
            .and_then(|v| v.get("website"))
            .and_then(|v| v.as_str())
        {
            push_property(&mut out, "URL", &[], &escape_value(link));
        }
    } else {
        for entry in websites {
            let entry_type = string_field(entry, "type").to_uppercase();
            let entry_type = if entry_type.is_empty() {
                "OTHER".to_string()
            } else {
                entry_type
            };
            push_property(
                &mut out,
                "URL",
                &[("TYPE", entry_type.as_str())],
                &escape_value(string_field(entry, "value")),
            );
        }
    }

    let mut group_counter = 0usize;
    let social_networks =
        vcard_links::normalize_social_networks(entries(contact, "social_networks").to_vec());
    for entry in &social_networks {
        let value = escape_value(string_field(entry, "value"));
        let kind = string_field(entry, "type");
        let label = string_field(entry, "label");
        if !vcard_links::is_known_social(kind) && !label.is_empty() {
            group_counter += 1;
            let type_param = vcard_links::social_type_param(label);
            push_property(
                &mut out,
                &format!("item{}.X-SOCIALPROFILE", group_counter),
                &[("TYPE", type_param.as_str())],
                &value,
            );
            push_property(
                &mut out,
                &format!("item{}.X-ABLabel", group_counter),
                &[],
                &escape_value(label),
            );
            continue;
        }
        let entry_type = if kind.is_empty() {
            "OTHER".to_string()
        } else {
            kind.to_uppercase()
        };
        push_property(
            &mut out,
            "X-SOCIALPROFILE",
            &[("TYPE", entry_type.as_str())],
            &value,
        );
    }

    for entry in entries(contact, "instant_messengers") {
        let entry_type = string_field(entry, "type").to_uppercase();
        let entry_type = if entry_type.is_empty() {
            "OTHER".to_string()
        } else {
            entry_type
        };
        push_property(
            &mut out,
            "IMPP",
            &[("TYPE", entry_type.as_str())],
            &escape_value(string_field(entry, "value")),
        );
    }

    let related_people =
        vcard_links::normalize_related_people(entries(contact, "related_people").to_vec());
    for relation in related_people
        .iter()
        .filter_map(vcard_links::decode_relation)
    {
        group_counter += 1;
        let std_type = vcard_links::relation_vcard_type(&relation.kind).unwrap_or("");
        push_property(
            &mut out,
            &format!("item{}.RELATED", group_counter),
            &[("TYPE", std_type), ("VALUE", "text")],
            &escape_value(&relation.value),
        );
        push_property(
            &mut out,
            &format!("item{}.X-ABLabel", group_counter),
            &[],
            &escape_value(&vcard_links::relation_ab_label(&relation)),
        );
    }

    let groups: Vec<String> = entries(contact, "groups")
        .iter()
        .filter_map(|v| v.as_str())
        .map(escape_value)
        .collect();
    if !groups.is_empty() {
        push_property(&mut out, "CATEGORIES", &[], &groups.join(","));
    }

    push_property(
        &mut out,
        "NOTE",
        &[],
        &escape_value(string_field(contact, "notes")),
    );
    push_property(
        &mut out,
        "X-PHONETIC-FIRST-NAME",
        &[],
        &escape_value(string_field(contact, "phonetic_first_name")),
    );
    push_property(
        &mut out,
        "X-PHONETIC-LAST-NAME",
        &[],
        &escape_value(string_field(contact, "phonetic_last_name")),
    );
    push_property(
        &mut out,
        BRIDGE_PRONOUNS_PROPERTY,
        &[],
        &escape_value(&vcard_links::clean_text(
            string_field(contact, "pronouns"),
            usize::MAX,
        )),
    );
    if contact
        .get("is_favorite")
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
    {
        push_property(&mut out, "X-ASTER-FAVORITE", &[], "1");
    }
    push_property(&mut out, "REV", &[], &escape_value(revision));

    out.push_str("END:VCARD\r\n");
    out
}

fn normalized_type(property: &VCardProperty, allowed: &[&str], fallback: &str) -> String {
    for raw in property.types() {
        let mapped = match raw.as_str() {
            "cell" | "mobile" | "iphone" => "mobile",
            "internet" | "pref" | "voice" => "",
            other => other,
        };
        if allowed.contains(&mapped) {
            return mapped.to_string();
        }
    }
    fallback.to_string()
}

fn set_string(map: &mut Map<String, Value>, key: &str, value: String) {
    if !value.is_empty() {
        map.insert(key.to_string(), Value::from(value));
    }
}

fn card_pronouns(properties: &[VCardProperty]) -> Option<String> {
    let values = |names: &[&str]| -> Vec<String> {
        properties
            .iter()
            .filter(|property| names.contains(&property.name.as_str()))
            .map(|property| vcard_links::clean_text(&unescape_value(&property.value), usize::MAX))
            .collect()
    };
    let mut found = values(STANDARD_PRONOUNS_PROPERTIES);
    found.extend(values(&[BRIDGE_PRONOUNS_PROPERTY]));
    let filled = found.iter().position(|value| !value.is_empty());
    found.into_iter().nth(filled.unwrap_or(0))
}

pub fn vcard_to_contact_update(text: &str, previous: Option<&str>) -> Map<String, Value> {
    let mut contact = vcard_to_contact(text);
    let saved = previous.and_then(|card| card_pronouns(&parse_properties(card)));
    let received = card_pronouns(&parse_properties(text));
    if received.is_none() || received == saved {
        set_string(&mut contact, "pronouns", saved.unwrap_or_default());
    }
    contact
}

pub fn vcard_to_contact_overlay(
    text: &str,
    previous_card: &str,
    previous: &Value,
) -> Map<String, Value> {
    let Some(mut contact) = previous.as_object().cloned() else {
        return vcard_to_contact_update(text, Some(previous_card));
    };
    let base = vcard_to_contact(previous_card);
    let received = vcard_to_contact_update(text, Some(previous_card));
    let carries = |name: &str| parse_properties(text).iter().any(|p| p.name == name);
    let keys: std::collections::BTreeSet<&String> = base.keys().chain(received.keys()).collect();
    for key in keys {
        let (before, after) = (base.get(key), received.get(key));
        if before == after || (key == "is_favorite" && !carries("X-ASTER-FAVORITE")) {
            continue;
        }
        if !carries_optional(text, key) {
            continue;
        }
        let Some(after) = after else {
            contact.remove(key);
            continue;
        };
        let value = overlay_entries(contact.get(key), before, after);
        contact.insert(key.clone(), value);
    }
    overlay_work_copy(
        &mut contact,
        &base,
        &received,
        "email_entries",
        "work_email",
    );
    overlay_work_copy(
        &mut contact,
        &base,
        &received,
        "phone_entries",
        "work_phone",
    );
    overlay_primary_address(&mut contact, previous, &base, &received);
    if !carries("X-ASTER-DATE") {
        keep_custom_dates(&mut contact, previous);
    }
    drop_cleared_website(&mut contact, &base, &received);
    contact
}

fn carries_optional(text: &str, key: &str) -> bool {
    let names: &[&str] = match key {
        "social_networks" => &["X-SOCIALPROFILE"],
        "instant_messengers" => &["IMPP"],
        "related_people" => &["RELATED", "X-ABRELATEDNAMES", "X-ASTER-RELATED"],
        "groups" => &["CATEGORIES"],
        "phonetic_first_name" => &["X-PHONETIC-FIRST-NAME"],
        "phonetic_last_name" => &["X-PHONETIC-LAST-NAME"],
        _ => return true,
    };
    parse_properties(text).iter().any(|property| {
        names.contains(&property.name.as_str())
            || (key == "related_people"
                && property.name == "X-ANDROID-CUSTOM"
                && property
                    .value
                    .starts_with("vnd.android.cursor.item/relation;"))
    })
}

fn overlay_fields(kept: &Value, before: &Value, after: &Value) -> Value {
    let (Some(kept), Some(before), Some(after)) =
        (kept.as_object(), before.as_object(), after.as_object())
    else {
        return after.clone();
    };
    let mut merged = kept.clone();
    let names: std::collections::BTreeSet<&String> = before.keys().chain(after.keys()).collect();
    for name in names {
        match (before.get(name), after.get(name)) {
            (old, new) if old == new => {}
            (_, Some(new)) => {
                merged.insert(name.clone(), new.clone());
            }
            (_, None) => {
                merged.remove(name);
            }
        }
    }
    Value::Object(merged)
}

fn listed<'a>(card: &'a Map<String, Value>, key: &str) -> &'a [Value] {
    card.get(key)
        .and_then(Value::as_array)
        .map_or(&[], Vec::as_slice)
}

fn overlay_work_copy(
    contact: &mut Map<String, Value>,
    base: &Map<String, Value>,
    received: &Map<String, Value>,
    list: &str,
    copy: &str,
) {
    let (before, after) = (listed(base, list), listed(received, list));
    if before == after {
        return;
    }
    let Some(saved) = contact.get(copy).and_then(Value::as_str) else {
        return;
    };
    let saved = saved.trim().to_lowercase();
    let holds = |entry: &Value| string_field(entry, "value").to_lowercase() == saved;
    let work = |entry: &Value| string_field(entry, "type") == "work";
    if !before.iter().any(holds) {
        return;
    }
    let was_work = before.iter().any(|entry| holds(entry) && work(entry));
    if after
        .iter()
        .any(|entry| holds(entry) && (work(entry) || !was_work))
    {
        return;
    }
    match after.iter().find(|entry| work(entry)) {
        Some(entry) => {
            let value = string_field(entry, "value").to_string();
            contact.insert(copy.to_string(), Value::from(value));
        }
        None => {
            contact.remove(copy);
        }
    }
}

fn overlay_primary_address(
    contact: &mut Map<String, Value>,
    previous: &Value,
    base: &Map<String, Value>,
    received: &Map<String, Value>,
) {
    let shown = listed(base, "address_entries");
    if shown == listed(received, "address_entries") {
        return;
    }
    let merged = listed(contact, "address_entries");
    let primary = merged
        .iter()
        .find(|entry| string_field(entry, "type") == "home")
        .or_else(|| merged.first())
        .cloned();
    let sole = merged.len() == 1 && entries(previous, "address_entries").is_empty();
    let primary = primary.map(
        |primary| match (previous.get("address"), base.get("address")) {
            (Some(saved), Some(before)) if sole && saved.is_object() => {
                overlay_fields(saved, before, &primary)
            }
            _ => primary,
        },
    );
    if !shown.is_empty() {
        for (copy, field) in [
            ("city", "city"),
            ("region", "state"),
            ("postal_code", "postal_code"),
            ("country", "country"),
        ] {
            if !contact.contains_key(copy) {
                continue;
            }
            let value = primary
                .as_ref()
                .map_or("", |entry| string_field(entry, field));
            if value.is_empty() {
                contact.remove(copy);
            } else {
                let value = value.to_string();
                contact.insert(copy.to_string(), Value::from(value));
            }
        }
    }
    match primary {
        Some(primary) => {
            contact.insert("address".to_string(), primary);
        }
        None if !shown.is_empty() => {
            contact.remove("address");
        }
        None => {}
    }
}

fn overlay_entries(previous: Option<&Value>, base: Option<&Value>, received: &Value) -> Value {
    let (Some(previous), Some(base), Some(list)) = (
        previous.and_then(Value::as_array),
        base.and_then(Value::as_array),
        received.as_array(),
    ) else {
        return received.clone();
    };
    let same_value =
        |a: &Value, b: &Value| a.get("value").is_some() && a.get("value") == b.get("value");
    let same_kind = |a: &Value, b: &Value| same_value(a, b) && a.get("type") == b.get("type");
    let aligned = base.len() == previous.len();
    let mut claimed = vec![false; base.len()];
    let mut sources: Vec<Option<usize>> = Vec::with_capacity(list.len());
    for entry in list {
        let found = (0..base.len()).find(|&i| !claimed[i] && &base[i] == entry);
        if let Some(index) = found {
            claimed[index] = true;
        }
        sources.push(found);
    }
    for (entry, source) in list.iter().zip(sources.iter_mut()) {
        if source.is_some() {
            continue;
        }
        let found = (0..base.len()).find(|&i| !claimed[i] && same_value(&base[i], entry));
        if let Some(index) = found {
            claimed[index] = true;
            *source = found;
        }
    }
    let unmatched: Vec<usize> = (0..list.len()).filter(|&i| sources[i].is_none()).collect();
    if let [position] = unmatched[..] {
        if list.len() == base.len() && !claimed[position] {
            sources[position] = Some(position);
        }
    }
    let merged = list
        .iter()
        .zip(sources)
        .map(|(entry, source)| match source {
            Some(index) if aligned => overlay_fields(&previous[index], &base[index], entry),
            Some(index) => previous
                .iter()
                .find(|p| same_kind(p, &base[index]))
                .or_else(|| previous.iter().find(|p| same_value(p, &base[index])))
                .map(|kept| overlay_fields(kept, &base[index], entry))
                .unwrap_or_else(|| entry.clone()),
            None => entry.clone(),
        });
    Value::Array(merged.collect())
}

fn keep_custom_dates(contact: &mut Map<String, Value>, previous: &Value) {
    let custom = |entry: &&Value| string_field(entry, "type") != "anniversary";
    let kept: Vec<Value> = entries(previous, "date_entries")
        .iter()
        .filter(custom)
        .cloned()
        .collect();
    if kept.is_empty() {
        return;
    }
    let mut dates: Vec<Value> = contact
        .get("date_entries")
        .and_then(Value::as_array)
        .map(|list| {
            list.iter()
                .filter(|entry| !custom(entry))
                .cloned()
                .collect()
        })
        .unwrap_or_default();
    dates.extend(kept);
    contact.insert("date_entries".to_string(), Value::Array(dates));
}

fn drop_cleared_website(
    contact: &mut Map<String, Value>,
    base: &Map<String, Value>,
    received: &Map<String, Value>,
) {
    let links = |card: &Map<String, Value>| -> Vec<String> {
        card.get("websites")
            .and_then(Value::as_array)
            .map(|list| {
                list.iter()
                    .map(|e| string_field(e, "value").to_string())
                    .collect()
            })
            .unwrap_or_default()
    };
    let (before, after) = (links(base), links(received));
    let Some(social) = contact
        .get_mut("social_links")
        .and_then(Value::as_object_mut)
    else {
        return;
    };
    let Some(website) = social
        .get("website")
        .and_then(Value::as_str)
        .map(|v| v.trim().to_string())
    else {
        return;
    };
    let removed = before.contains(&website) || (after.is_empty() && !before.is_empty());
    if removed && !after.contains(&website) {
        social.remove("website");
    }
}

pub fn vcard_to_contact(text: &str) -> Map<String, Value> {
    let mut contact = Map::new();
    let mut emails: Vec<Value> = Vec::new();
    let mut email_entries: Vec<Value> = Vec::new();
    let mut phone_entries: Vec<Value> = Vec::new();
    let mut address_entries: Vec<Value> = Vec::new();
    let mut websites: Vec<Value> = Vec::new();
    let mut social_networks: Vec<Value> = Vec::new();
    let mut instant_messengers: Vec<Value> = Vec::new();
    let mut related_people: Vec<Value> = Vec::new();
    let mut date_entries: Vec<Value> = Vec::new();
    let mut groups: Vec<Value> = Vec::new();
    let mut formatted_name = String::new();

    let properties = parse_properties(text);
    if let Some(pronouns) = card_pronouns(&properties) {
        let pronouns = vcard_links::clean_text(&pronouns, vcard_links::MAX_RELATION_VALUE_LENGTH);
        set_string(&mut contact, "pronouns", pronouns);
    }
    let mut group_labels: HashMap<String, String> = HashMap::new();
    for property in &properties {
        if property.name != "X-ABLABEL" {
            continue;
        }
        if let Some(group) = &property.group {
            let label = unescape_value(&property.value).trim().to_string();
            if !label.is_empty() {
                group_labels.entry(group.clone()).or_insert(label);
            }
        }
    }

    for property in properties {
        let value = unescape_value(&property.value);
        let group_label = property
            .group
            .as_ref()
            .and_then(|group| group_labels.get(group))
            .map(|label| label.as_str());
        match property.name.as_str() {
            "FN" => formatted_name = value.trim().to_string(),
            "N" => {
                let parts = split_unescaped(&property.value, ';');
                let get = |index: usize| {
                    parts
                        .get(index)
                        .map(|p| unescape_value(p).trim().to_string())
                        .unwrap_or_default()
                };
                set_string(&mut contact, "last_name", get(0));
                set_string(&mut contact, "first_name", get(1));
                set_string(&mut contact, "middle_name", get(2));
                set_string(&mut contact, "title", get(3));
                set_string(&mut contact, "name_suffix", get(4));
            }
            "NICKNAME" => set_string(&mut contact, "nickname", value.trim().to_string()),
            "EMAIL" => {
                let address = value.trim().to_string();
                if address.is_empty() {
                    continue;
                }
                let entry_type = normalized_type(&property, &["home", "work", "other"], "other");
                emails.push(Value::from(address.clone()));
                email_entries.push(serde_json::json!({
                    "value": address,
                    "type": entry_type,
                }));
            }
            "TEL" => {
                let number = value.trim().to_string();
                if number.is_empty() {
                    continue;
                }
                let entry_type = normalized_type(
                    &property,
                    &["mobile", "home", "work", "fax", "pager", "other"],
                    "other",
                );
                phone_entries.push(serde_json::json!({
                    "value": number,
                    "type": entry_type,
                }));
            }
            "ORG" => {
                let parts = split_unescaped(&property.value, ';');
                let get = |index: usize| {
                    parts
                        .get(index)
                        .map(|p| unescape_value(p).trim().to_string())
                        .unwrap_or_default()
                };
                set_string(&mut contact, "company", get(0));
                set_string(&mut contact, "department", get(1));
            }
            "TITLE" => set_string(&mut contact, "job_title", value.trim().to_string()),
            "ROLE" => set_string(&mut contact, "role", value.trim().to_string()),
            "ADR" => {
                let parts = split_unescaped(&property.value, ';');
                let get = |index: usize| {
                    parts
                        .get(index)
                        .map(|p| unescape_value(p).trim().to_string())
                        .unwrap_or_default()
                };
                let entry_type = normalized_type(&property, &["home", "work", "other"], "other");
                let street = get(2);
                let city = get(3);
                let state = get(4);
                let postal_code = get(5);
                let country = get(6);
                if street.is_empty()
                    && city.is_empty()
                    && state.is_empty()
                    && postal_code.is_empty()
                    && country.is_empty()
                {
                    continue;
                }
                address_entries.push(serde_json::json!({
                    "type": entry_type,
                    "street": street,
                    "city": city,
                    "state": state,
                    "postal_code": postal_code,
                    "country": country,
                }));
            }
            "BDAY" => set_string(&mut contact, "birthday", value.trim().to_string()),
            "ANNIVERSARY" => {
                let date = value.trim().to_string();
                if !date.is_empty() {
                    date_entries.push(serde_json::json!({
                        "value": date,
                        "type": "anniversary",
                    }));
                }
            }
            "X-ASTER-DATE" => {
                let date = value.trim().to_string();
                if !date.is_empty() {
                    let entry_type = normalized_type(
                        &property,
                        &["anniversary", "graduation", "wedding", "other"],
                        "other",
                    );
                    date_entries.push(serde_json::json!({
                        "value": date,
                        "type": entry_type,
                    }));
                }
            }
            "URL" => {
                let link = value.trim().to_string();
                if !link.is_empty() {
                    let entry_type =
                        normalized_type(&property, &["private", "work", "blog", "other"], "other");
                    websites.push(serde_json::json!({
                        "value": link,
                        "type": entry_type,
                    }));
                }
            }
            "X-SOCIALPROFILE" => {
                let raw_handle = value.trim().to_string();
                let is_apple = raw_handle
                    .get(..8)
                    .map(|prefix| prefix.eq_ignore_ascii_case("x-apple:"))
                    .unwrap_or(false);
                let handle = if is_apple {
                    property
                        .param("x-user")
                        .unwrap_or_else(|| raw_handle[8..].trim().to_string())
                } else {
                    raw_handle
                };
                if !handle.is_empty() {
                    let mut tokens: Vec<String> =
                        property.param("x-service-type").into_iter().collect();
                    tokens.extend(property.raw_types());
                    let (entry_type, label) = vcard_links::social_from_tokens(&tokens, group_label);
                    let mut entry = serde_json::json!({
                        "value": handle,
                        "type": entry_type,
                    });
                    if let Some(label) = label {
                        entry["label"] = Value::from(label);
                    }
                    social_networks.push(entry);
                }
            }
            "IMPP" => {
                let handle = value.trim().to_string();
                if !handle.is_empty() {
                    let entry_type = normalized_type(
                        &property,
                        &["signal", "matrix", "telegram", "whatsapp", "xmpp", "other"],
                        "other",
                    );
                    instant_messengers.push(serde_json::json!({
                        "value": handle,
                        "type": entry_type,
                    }));
                }
            }
            "RELATED" | "X-ABRELATEDNAMES" | "X-ASTER-RELATED" => {
                let person = value.trim().to_string();
                let is_uri = person
                    .get(..9)
                    .map(|prefix| prefix.eq_ignore_ascii_case("urn:uuid:"))
                    .unwrap_or(false);
                if !person.is_empty() && !is_uri {
                    let (kind, label) = match group_label {
                        Some(label) => vcard_links::relation_from_label(label),
                        None => vcard_links::relation_from_types(&property.raw_types()),
                    };
                    related_people.push(vcard_links::encode_relation(&kind, &label, &person));
                }
            }
            "X-ANDROID-CUSTOM" => {
                let parts: Vec<String> = split_unescaped(&property.value, ';')
                    .iter()
                    .map(|part| unescape_value(part))
                    .collect();
                let field = |index: usize| parts.get(index).map(|p| p.trim()).unwrap_or("");
                if field(0).eq_ignore_ascii_case("vnd.android.cursor.item/relation")
                    && !field(1).is_empty()
                {
                    let type_int = field(2).parse::<i64>().unwrap_or(0);
                    let (kind, label) = vcard_links::relation_from_android_type(type_int, field(3));
                    related_people.push(vcard_links::encode_relation(&kind, &label, field(1)));
                }
            }
            "CATEGORIES" => {
                for group in split_unescaped(&property.value, ',') {
                    let name = unescape_value(&group).trim().to_string();
                    if !name.is_empty() {
                        groups.push(Value::from(name));
                    }
                }
            }
            "NOTE" => set_string(&mut contact, "notes", value),
            "X-PHONETIC-FIRST-NAME" => set_string(
                &mut contact,
                "phonetic_first_name",
                value.trim().to_string(),
            ),
            "X-PHONETIC-LAST-NAME" => {
                set_string(&mut contact, "phonetic_last_name", value.trim().to_string())
            }
            "X-ASTER-FAVORITE" => {
                contact.insert("is_favorite".to_string(), Value::from(value.trim() == "1"));
            }
            _ => {}
        }
    }

    let fallback = fallback_display_name(&serde_json::json!({
        "nickname": contact.get("nickname"),
        "company": contact.get("company"),
        "emails": emails,
    }));
    if !contact.contains_key("first_name")
        && !contact.contains_key("last_name")
        && formatted_name != fallback
    {
        let mut parts = formatted_name.splitn(2, ' ');
        let first = parts.next().unwrap_or("").trim().to_string();
        let last = parts.next().unwrap_or("").trim().to_string();
        set_string(&mut contact, "first_name", first);
        set_string(&mut contact, "last_name", last);
    }

    contact
        .entry("first_name".to_string())
        .or_insert_with(|| Value::from(""));
    contact
        .entry("last_name".to_string())
        .or_insert_with(|| Value::from(""));
    contact.insert("emails".to_string(), Value::Array(emails));

    if let Some(primary) = phone_entries
        .first()
        .and_then(|entry| entry.get("value"))
        .and_then(|v| v.as_str())
    {
        contact.insert("phone".to_string(), Value::from(primary));
    }
    if let Some(primary) = address_entries.first() {
        contact.insert("address".to_string(), primary.clone());
    }

    let mut insert_list = |key: &str, list: Vec<Value>| {
        if !list.is_empty() {
            contact.insert(key.to_string(), Value::Array(list));
        }
    };
    insert_list("email_entries", email_entries);
    insert_list("phone_entries", phone_entries);
    insert_list("address_entries", address_entries);
    insert_list("websites", websites);
    insert_list(
        "social_networks",
        vcard_links::normalize_social_networks(social_networks),
    );
    insert_list("instant_messengers", instant_messengers);
    insert_list(
        "related_people",
        vcard_links::normalize_related_people(related_people),
    );
    insert_list("date_entries", date_entries);
    insert_list("groups", groups);

    contact
        .entry("is_favorite".to_string())
        .or_insert_with(|| Value::from(false));

    contact
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_contact() -> Value {
        serde_json::json!({
            "first_name": "Ada",
            "last_name": "Lovelace",
            "middle_name": "Byron",
            "emails": ["ada@example.com", "ada@home.example"],
            "email_entries": [
                { "value": "ada@example.com", "type": "work" },
                { "value": "ada@home.example", "type": "home" }
            ],
            "phone_entries": [{ "value": "+15550000", "type": "mobile" }],
            "company": "Analytical Engines",
            "department": "Research",
            "job_title": "Mathematician",
            "address_entries": [{
                "type": "home",
                "street": "12 Mill; Lane",
                "city": "London",
                "state": "",
                "postal_code": "NW1",
                "country": "UK"
            }],
            "birthday": "1815-12-10",
            "notes": "First line\nsecond, line",
            "groups": ["Pioneers", "Math"],
            "is_favorite": true
        })
    }

    #[test]
    fn a_type_label_cannot_add_a_property_or_a_line() {
        let contact = serde_json::json!({
            "first_name": "Eve",
            "email_entries": [
                { "value": "eve@example.com", "type": "work:x\r\nTEL:+1999\r\nEMAIL" },
                { "value": "two@example.com", "type": "home;X-EVIL=1:injected@example.com\nNOTE:pwned" }
            ],
            "phone_entries": [{ "value": "+15550000", "type": "cell\",\"x\":y" }],
            "address_entries": [{ "type": "home\nORG:Evil", "street": "1 Road" }]
        });
        let card = contact_to_vcard("uid-9", &contact, "2026-10-03T00:00:00Z");

        assert!(!card.contains("\r\nTEL:+1999"));
        assert!(!card.contains("\r\nNOTE:pwned"));
        assert!(!card.contains("\r\nORG:Evil"));
        for line in card.split("\r\n") {
            assert!(!line.contains('\r') && !line.contains('\n'), "{:?}", line);
        }

        let properties = parse_properties(&card);
        let names: Vec<&str> = properties.iter().map(|p| p.name.as_str()).collect();
        assert_eq!(names.iter().filter(|n| **n == "EMAIL").count(), 2);
        assert_eq!(names.iter().filter(|n| **n == "TEL").count(), 1);
        assert!(!names.contains(&"NOTE"));
        assert!(!names.contains(&"ORG"));
        let emails: Vec<&str> = properties
            .iter()
            .filter(|p| p.name == "EMAIL")
            .map(|p| p.value.as_str())
            .collect();
        assert_eq!(emails, vec!["eve@example.com", "two@example.com"]);
        let tel = properties.iter().find(|p| p.name == "TEL").unwrap();
        assert_eq!(tel.value, "+15550000");
        assert!(properties
            .iter()
            .all(|p| !p.params.iter().any(|(k, _)| k == "X-EVIL")));
    }

    #[test]
    fn type_labels_are_cleaned_but_ordinary_ones_pass_through() {
        assert_eq!(param_list_value("INTERNET,WORK"), "INTERNET,WORK");
        assert_eq!(param_list_value("My Label"), "My Label");
        assert_eq!(param_list_value("a:b"), "\"a:b\"");
        assert_eq!(param_list_value("a;b,c"), "\"a;b\",c");
        assert_eq!(param_list_value("a\r\nb"), "ab");
        assert_eq!(param_list_value("\"quoted\""), "quoted");
        assert_eq!(param_list_value(" , ,"), "");
        assert_eq!(param_list_value("\r\n"), "");
    }

    #[test]
    fn emits_a_well_formed_vcard() {
        let card = contact_to_vcard("uid-1", &sample_contact(), "2026-08-21T00:00:00Z");

        assert!(card.starts_with("BEGIN:VCARD\r\nVERSION:3.0\r\n"));
        assert!(card.ends_with("END:VCARD\r\n"));
        assert!(card.contains("UID:uid-1\r\n"));
        assert!(card.contains("FN:Ada Lovelace\r\n"));
        assert!(card.contains("N:Lovelace;Ada;Byron;;\r\n"));
        assert!(card.contains("ORG:Analytical Engines;Research\r\n"));
        assert!(card.contains("CATEGORIES:Pioneers,Math\r\n"));
        assert!(card.contains("X-ASTER-FAVORITE:1\r\n"));
    }

    #[test]
    fn escapes_separators_and_newlines_in_values() {
        let card = contact_to_vcard("uid-1", &sample_contact(), "rev");

        assert!(card.contains("NOTE:First line\\nsecond\\, line\r\n"));
        assert!(card.contains(";12 Mill\\; Lane;London;;NW1;UK\r\n"));
    }

    #[test]
    fn round_trips_contact_fields() {
        let original = sample_contact();
        let card = contact_to_vcard("uid-1", &original, "rev");
        let parsed = Value::Object(vcard_to_contact(&card));

        assert_eq!(parsed["first_name"], original["first_name"]);
        assert_eq!(parsed["last_name"], original["last_name"]);
        assert_eq!(parsed["middle_name"], original["middle_name"]);
        assert_eq!(parsed["company"], original["company"]);
        assert_eq!(parsed["department"], original["department"]);
        assert_eq!(parsed["job_title"], original["job_title"]);
        assert_eq!(parsed["birthday"], original["birthday"]);
        assert_eq!(parsed["notes"], original["notes"]);
        assert_eq!(parsed["groups"], original["groups"]);
        assert_eq!(parsed["is_favorite"], Value::from(true));
        assert_eq!(parsed["emails"], original["emails"]);
        assert_eq!(parsed["email_entries"], original["email_entries"]);
        assert_eq!(parsed["phone_entries"], original["phone_entries"]);
        assert_eq!(parsed["address_entries"], original["address_entries"]);
    }

    #[test]
    fn unfolds_continuation_lines_before_parsing() {
        let card = "BEGIN:VCARD\r\nVERSION:3.0\r\nFN:Ada Lov\r\n elace\r\nEND:VCARD\r\n";
        let parsed = vcard_to_contact(card);

        assert_eq!(parsed["first_name"], Value::from("Ada"));
        assert_eq!(parsed["last_name"], Value::from("Lovelace"));
    }

    #[test]
    fn folds_long_values_at_the_line_limit() {
        let contact = serde_json::json!({
            "first_name": "A",
            "last_name": "B",
            "emails": [],
            "notes": "x".repeat(400),
        });
        let card = contact_to_vcard("uid", &contact, "rev");

        for line in card.split("\r\n") {
            assert!(
                line.len() <= FOLD_WIDTH + 1,
                "line too long: {}",
                line.len()
            );
        }
        assert_eq!(
            Value::Object(vcard_to_contact(&card))["notes"],
            Value::from("x".repeat(400))
        );
    }

    #[test]
    fn falls_back_to_the_formatted_name_when_n_is_absent() {
        let card = "BEGIN:VCARD\r\nVERSION:3.0\r\nFN:Grace Hopper\r\nEND:VCARD\r\n";
        let parsed = vcard_to_contact(card);

        assert_eq!(parsed["first_name"], Value::from("Grace"));
        assert_eq!(parsed["last_name"], Value::from("Hopper"));
    }

    fn assert_nameless_round_trip(contact: Value) {
        let card = contact_to_vcard("nameless-1", &contact, "1");
        let parsed = vcard_to_contact(&card);
        assert_eq!(parsed["first_name"], Value::from(""), "card: {}", card);
        assert_eq!(parsed["last_name"], Value::from(""), "card: {}", card);
    }

    #[test]
    fn company_only_contact_keeps_an_empty_name() {
        let contact = serde_json::json!({"company": "Acme Corp", "emails": ["sales@acme.example"]});
        assert_nameless_round_trip(contact.clone());
        let parsed = vcard_to_contact(&contact_to_vcard("c", &contact, "1"));
        assert_eq!(parsed["company"], Value::from("Acme Corp"));
    }

    #[test]
    fn nickname_only_contact_keeps_an_empty_name() {
        let contact = serde_json::json!({"nickname": "Big Al", "company": "Acme Corp"});
        assert_nameless_round_trip(contact.clone());
        let parsed = vcard_to_contact(&contact_to_vcard("n", &contact, "1"));
        assert_eq!(parsed["nickname"], Value::from("Big Al"));
    }

    #[test]
    fn email_only_contact_keeps_an_empty_name() {
        assert_nameless_round_trip(serde_json::json!({"emails": ["solo@example.com"]}));
    }

    #[test]
    fn company_card_without_n_is_not_split_into_a_name() {
        let card = "BEGIN:VCARD\r\nVERSION:4.0\r\nFN:Acme Corp\r\nORG:Acme Corp\r\nEND:VCARD\r\n";
        let parsed = vcard_to_contact(card);
        assert_eq!(parsed["first_name"], Value::from(""));
        assert_eq!(parsed["last_name"], Value::from(""));
    }

    #[test]
    fn empty_n_with_a_personal_formatted_name_still_fills_the_name() {
        let card =
            "BEGIN:VCARD\r\nVERSION:3.0\r\nFN:Grace Hopper\r\nN:;;;;\r\nORG:Navy\r\nEND:VCARD\r\n";
        let parsed = vcard_to_contact(card);
        assert_eq!(parsed["first_name"], Value::from("Grace"));
        assert_eq!(parsed["last_name"], Value::from("Hopper"));
    }

    #[test]
    fn maps_apple_type_aliases_onto_aster_types() {
        let card = "BEGIN:VCARD\r\nVERSION:3.0\r\nFN:A B\r\nTEL;TYPE=IPHONE:+1555\r\nEMAIL;TYPE=INTERNET,WORK:a@b.c\r\nEND:VCARD\r\n";
        let parsed = vcard_to_contact(card);

        assert_eq!(parsed["phone_entries"][0]["type"], Value::from("mobile"));
        assert_eq!(parsed["email_entries"][0]["type"], Value::from("work"));
    }

    #[test]
    fn extracts_the_uid_property() {
        let card = "BEGIN:VCARD\r\nVERSION:3.0\r\nUID:abc-123\r\nFN:A B\r\nEND:VCARD\r\n";

        assert_eq!(extract_uid(card).as_deref(), Some("abc-123"));
        assert!(extract_uid("BEGIN:VCARD\r\nEND:VCARD\r\n").is_none());
    }

    #[test]
    fn ignores_property_groups_in_names() {
        let card = "BEGIN:VCARD\r\nVERSION:3.0\r\nitem1.EMAIL;TYPE=WORK:a@b.c\r\nEND:VCARD\r\n";
        let parsed = vcard_to_contact(card);

        assert_eq!(parsed["emails"][0], Value::from("a@b.c"));
    }

    #[test]
    fn a_card_without_any_name_still_produces_required_fields() {
        let parsed = vcard_to_contact("BEGIN:VCARD\r\nVERSION:3.0\r\nEND:VCARD\r\n");

        assert_eq!(parsed["first_name"], Value::from(""));
        assert_eq!(parsed["last_name"], Value::from(""));
        assert_eq!(parsed["emails"], Value::Array(vec![]));
        assert_eq!(parsed["is_favorite"], Value::from(false));
    }

    fn card_with(lines: &[&str]) -> String {
        let mut card = String::from("BEGIN:VCARD\r\nVERSION:3.0\r\nFN:Ada\r\n");
        for line in lines {
            card.push_str(line);
            card.push_str("\r\n");
        }
        card.push_str("END:VCARD\r\n");
        card
    }

    fn decoded(parsed: &Map<String, Value>) -> Vec<(String, String, String)> {
        parsed
            .get("related_people")
            .and_then(|v| v.as_array())
            .map(|list| {
                list.iter()
                    .filter_map(vcard_links::decode_relation)
                    .map(|r| (r.kind, r.label, r.value))
                    .collect()
            })
            .unwrap_or_default()
    }

    fn rel(kind: &str, label: &str, value: &str) -> (String, String, String) {
        (kind.to_string(), label.to_string(), value.to_string())
    }

    #[test]
    fn relations_round_trip_every_kind_and_custom_label() {
        let kinds = [
            "friend",
            "manager",
            "partner",
            "assistant",
            "spouse",
            "relative",
            "child",
            "mother",
            "father",
            "brother",
            "sister",
            "custom",
        ];
        let related: Vec<Value> = kinds
            .iter()
            .enumerate()
            .map(|(index, kind)| {
                let label = if *kind == "custom" { "Godparent" } else { "" };
                vcard_links::encode_relation(kind, label, &format!("Person {}", index))
            })
            .collect();
        let contact = serde_json::json!({ "first_name": "Ada", "related_people": related });
        let card = contact_to_vcard("uid-r", &contact, "rev");

        assert!(card.contains(".RELATED;TYPE=parent;VALUE=text:Person 7\r\n"));
        assert!(card.contains(".X-ABLabel:_$!<Mother>!$_\r\n"));
        assert!(card.contains(".X-ABLabel:Godparent\r\n"));
        assert!(!card.contains("X-ASTER-RELATED"));
        let parsed = vcard_to_contact(&card);
        let expected: Vec<_> = kinds
            .iter()
            .enumerate()
            .map(|(index, kind)| {
                let label = if *kind == "custom" { "Godparent" } else { "" };
                rel(kind, label, &format!("Person {}", index))
            })
            .collect();
        assert_eq!(decoded(&parsed), expected);
    }

    #[test]
    fn relation_values_keep_separators_emoji_and_rtl_text() {
        let value = "Ana; Lima, \u{0645}\u{0631}\u{064a}\u{0645} \u{1F338}";
        let contact = serde_json::json!({
            "first_name": "Ada",
            "related_people": [{ "value": value, "type": "other", "label": "Tutor, music" }]
        });
        let parsed = vcard_to_contact(&contact_to_vcard("uid-r", &contact, "rev"));

        assert_eq!(
            parsed["related_people"],
            serde_json::json!([{ "value": value, "type": "other", "label": "Tutor, music" }])
        );
    }

    #[test]
    fn a_contact_without_relations_writes_none() {
        let card = contact_to_vcard("uid-1", &sample_contact(), "rev");

        assert!(!card.contains("RELATED"));
        assert!(!vcard_to_contact(&card).contains_key("related_people"));
    }

    #[test]
    fn reads_vcard_four_related_types() {
        let parsed = vcard_to_contact(&card_with(&[
            "RELATED;TYPE=kin;VALUE=text:Mei",
            "RELATED;TYPE=spouse:Sam",
            "RELATED;TYPE=co-worker;VALUE=text:Kim",
            "RELATED;VALUE=uri:urn:uuid:4fbe8971-0bc3-424c-9c26-36c3e1eff6b1",
        ]));

        assert_eq!(
            decoded(&parsed),
            vec![
                rel("relative", "", "Mei"),
                rel("spouse", "", "Sam"),
                rel("custom", "co-worker", "Kim"),
            ]
        );
    }

    #[test]
    fn reads_apple_related_names_with_group_labels() {
        let parsed = vcard_to_contact(&card_with(&[
            "item1.X-ABRELATEDNAMES:Ana Lima",
            "item1.X-ABLabel:_$!<Mother>!$_",
            "item2.X-ABRELATEDNAMES:Rui",
            "item2.X-ABLabel:Godparent",
            "item3.X-ABRELATEDNAMES;type=pref:Leo",
            "item3.X-ABLabel:_$!<Brother>!$_",
        ]));

        assert_eq!(
            decoded(&parsed),
            vec![
                rel("mother", "", "Ana Lima"),
                rel("custom", "Godparent", "Rui"),
                rel("brother", "", "Leo"),
            ]
        );
    }

    #[test]
    fn reads_android_custom_relations_and_ignores_other_mimetypes() {
        let parsed = vcard_to_contact(&card_with(&[
            "X-ANDROID-CUSTOM:vnd.android.cursor.item/relation;Ana Lima;8;;;;;;;;;;;;;",
            "X-ANDROID-CUSTOM:vnd.android.cursor.item/relation;Rui;0;Godparent;;;;;;;;;;;;",
            "X-ANDROID-CUSTOM:vnd.android.cursor.item/nickname;Ace;1;;;;;;;;;;;;;",
        ]));

        assert_eq!(
            decoded(&parsed),
            vec![
                rel("mother", "", "Ana Lima"),
                rel("custom", "Godparent", "Rui")
            ]
        );
    }

    #[test]
    fn reads_legacy_bridge_relation_lines() {
        let parsed = vcard_to_contact(&card_with(&[
            "X-ASTER-RELATED;TYPE=PARENT:Bo",
            "X-ASTER-RELATED;TYPE=OTHER:Rui",
            "X-ASTER-RELATED;TYPE=FRIEND:Sam",
            "X-ASTER-RELATED;TYPE=FRIEND:sam",
            "X-ASTER-RELATED;TYPE=FRIEND:   ",
        ]));

        assert_eq!(
            decoded(&parsed),
            vec![
                rel("parent", "", "Bo"),
                rel("custom", "", "Rui"),
                rel("friend", "", "Sam")
            ]
        );
    }

    #[test]
    fn custom_socials_round_trip_with_labels() {
        let contact = serde_json::json!({
            "first_name": "Ada",
            "social_networks": [
                { "value": "https://studio.example.net/a", "type": "other", "label": "Band page" },
                { "value": "pat_the_coach", "type": "other", "label": "Strava" },
                { "value": "@ada@hachyderm.io", "type": "mastodon" },
                { "value": "ada", "type": "github" },
                { "value": "  ", "type": "other", "label": "Empty" }
            ]
        });
        let card = contact_to_vcard("uid-s", &contact, "rev");

        assert!(
            card.contains("item1.X-SOCIALPROFILE;TYPE=Band-page:https://studio.example.net/a\r\n")
        );
        assert!(card.contains("item1.X-ABLabel:Band page\r\n"));
        assert!(card.contains("X-SOCIALPROFILE;TYPE=GITHUB:ada\r\n"));
        let parsed = vcard_to_contact(&card);
        assert_eq!(
            parsed["social_networks"],
            serde_json::json!([
                { "value": "https://studio.example.net/a", "type": "other", "label": "Band page" },
                { "value": "pat_the_coach", "type": "other", "label": "Strava" },
                { "value": "@ada@hachyderm.io", "type": "mastodon" },
                { "value": "ada", "type": "github" }
            ])
        );
    }

    #[test]
    fn reads_apple_social_profiles_and_old_unlabeled_cards() {
        let parsed = vcard_to_contact(&card_with(&[
            "item1.X-SOCIALPROFILE;type=Strava;x-user=pat:x-apple:pat",
            "item1.X-ABLabel:Strava",
            "X-SOCIALPROFILE;type=twitter:https://x.com/ada",
            "X-SOCIALPROFILE;TYPE=Band:https://band.example/",
            "X-SOCIALPROFILE;TYPE=LINKEDIN:https://linkedin.com/in/ada",
        ]));

        assert_eq!(
            parsed["social_networks"],
            serde_json::json!([
                { "value": "pat", "type": "other", "label": "Strava" },
                { "value": "https://x.com/ada", "type": "twitter" },
                { "value": "https://band.example/", "type": "other", "label": "Band" },
                { "value": "https://linkedin.com/in/ada", "type": "linkedin" }
            ])
        );
    }

    #[test]
    fn a_social_label_cannot_inject_a_property() {
        let contact = serde_json::json!({
            "first_name": "Eve",
            "social_networks": [
                { "value": "x", "type": "other", "label": "Bad\r\nNOTE:pwned;a=b:c" }
            ]
        });
        let card = contact_to_vcard("uid-e", &contact, "rev");

        assert!(!card.contains("\r\nNOTE:pwned"));
        assert!(!parse_properties(&card).iter().any(|p| p.name == "NOTE"));
    }

    fn pronouns_card(value: &str) -> String {
        let contact = serde_json::json!({ "first_name": "Ada", "pronouns": value });
        contact_to_vcard("uid-p", &contact, "rev")
    }

    #[test]
    fn pronouns_are_read_from_every_property_name() {
        for line in [
            "PRONOUNS:they/them",
            "X-PRONOUNS:they/them",
            "X-ASTER-PRONOUNS:they/them",
            "PRONOUNS;LANGUAGE=en;PREF=1:they/them",
        ] {
            let parsed = vcard_to_contact(&card_with(&[line]));
            assert_eq!(parsed["pronouns"], Value::from("they/them"), "{line}");
        }
    }

    #[test]
    fn standard_pronouns_names_win_over_the_bridge_name() {
        let parsed = vcard_to_contact(&card_with(&[
            "PRONOUNS: ",
            "X-PRONOUNS:she/her",
            "X-ASTER-PRONOUNS:they/them",
        ]));
        assert_eq!(parsed["pronouns"], Value::from("she/her"));

        let previous = pronouns_card("they/them");
        for edited in ["PRONOUNS:she/her", "X-PRONOUNS:she/her"] {
            let card = card_with(&["X-ASTER-PRONOUNS:they/them", edited]);
            assert_eq!(
                vcard_to_contact(&card)["pronouns"],
                Value::from("she/her"),
                "{edited}"
            );
            let parsed = vcard_to_contact_update(&card, Some(&previous));
            assert_eq!(parsed["pronouns"], Value::from("she/her"), "{edited}");
        }
    }

    #[test]
    fn a_blank_standard_name_leaves_the_bridge_value() {
        let card = card_with(&["PRONOUNS:", "X-ASTER-PRONOUNS:they/them"]);
        let parsed = vcard_to_contact_update(&card, Some(&pronouns_card("they/them")));
        assert_eq!(parsed["pronouns"], Value::from("they/them"));
    }

    #[test]
    fn missing_or_blank_pronouns_stay_absent() {
        assert!(!vcard_to_contact(&card_with(&[])).contains_key("pronouns"));
        assert!(!vcard_to_contact(&card_with(&["X-PRONOUNS: \\n "])).contains_key("pronouns"));
        assert!(!pronouns_card(" \r\n ").contains("PRONOUNS"));

        for previous in [None, Some(pronouns_card(""))] {
            let parsed = vcard_to_contact_update(&card_with(&[]), previous.as_deref());
            assert!(!parsed.contains_key("pronouns"));
        }
    }

    #[test]
    fn pronouns_are_kept_when_a_card_has_none_of_the_names() {
        for saved in ["they/them".to_string(), "a".repeat(260)] {
            let previous = pronouns_card(&saved);
            let parsed = vcard_to_contact_update(&card_with(&["NOTE:new"]), Some(&previous));
            assert_eq!(parsed["pronouns"], Value::from(saved));
            assert_eq!(parsed["notes"], Value::from("new"));
        }
    }

    #[test]
    fn a_blank_pronouns_field_clears_the_saved_value() {
        let previous = pronouns_card("they/them");
        for line in ["PRONOUNS:", "X-PRONOUNS: ", "X-ASTER-PRONOUNS:"] {
            let parsed = vcard_to_contact_update(&card_with(&[line]), Some(&previous));
            assert!(!parsed.contains_key("pronouns"), "{line}");
        }
    }

    #[test]
    fn only_pronouns_are_kept_when_a_card_leaves_fields_out() {
        let contact = serde_json::json!({
            "first_name": "Ada",
            "pronouns": "they/them",
            "company": "Acme",
            "phonetic_first_name": "Ay-da",
        });
        let previous = contact_to_vcard("uid-p", &contact, "rev");
        let parsed = vcard_to_contact_update(&card_with(&[]), Some(&previous));
        assert_eq!(parsed["pronouns"], Value::from("they/them"));
        assert!(!parsed.contains_key("company"));
        assert!(!parsed.contains_key("phonetic_first_name"));
    }

    #[test]
    fn pronouns_round_trip_under_the_current_property_name() {
        let emoji = "\u{1F308}".repeat(200);
        for value in [
            "they/them",
            "xe, xem; xyr \\ any",
            "\u{5D4}\u{5D9}\u{5D0}/\u{5D4}\u{5DD}",
            "they \u{1F3F3}\u{FE0F}\u{200D}\u{1F308}",
            emoji.as_str(),
        ] {
            let card = pronouns_card(value);
            assert!(card.contains("\r\nX-ASTER-PRONOUNS:"));
            assert_eq!(vcard_to_contact(&card)["pronouns"], Value::from(value));
        }
    }

    #[test]
    fn pronouns_cannot_add_a_line_or_keep_control_characters() {
        let card = pronouns_card("they\r\nTEL:+15550100\u{2028}\u{7}x");
        assert!(!parse_properties(&card).iter().any(|p| p.name == "TEL"));
        assert!(!card.contains(['\u{2028}', '\u{7}']));

        let parsed = vcard_to_contact(&card_with(&["PRONOUNS:she\\nher\u{7}"]));
        assert_eq!(parsed["pronouns"], Value::from("she her"));
    }

    #[test]
    fn new_pronouns_are_limited_without_splitting_an_emoji() {
        let line = format!("PRONOUNS:{}", "\u{1F308}".repeat(300));
        let parsed = vcard_to_contact(&card_with(&[&line]));
        assert_eq!(parsed["pronouns"], Value::from("\u{1F308}".repeat(200)));
    }

    #[test]
    fn longer_saved_pronouns_are_shortened_only_when_edited() {
        let saved = "a".repeat(260);
        let previous = pronouns_card(&saved);

        let same = card_with(&[&format!("X-ASTER-PRONOUNS:{saved}"), "NOTE:new"]);
        let parsed = vcard_to_contact_update(&same, Some(&previous));
        assert_eq!(parsed["pronouns"], Value::from(saved.clone()));
        assert_eq!(parsed["notes"], Value::from("new"));

        let edited = card_with(&[&format!("X-ASTER-PRONOUNS:{saved}b")]);
        let parsed = vcard_to_contact_update(&edited, Some(&previous));
        assert_eq!(parsed["pronouns"], Value::from("a".repeat(200)));

        let parsed = vcard_to_contact_update(&same, None);
        assert_eq!(parsed["pronouns"], Value::from("a".repeat(200)));
    }
}
