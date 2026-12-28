//
// Aster Communications Inc.
//
// Copyright (c) 2026 Aster Communications Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later
//
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use serde_json::{json, Value};

use crate::folder_ops::FolderOpError;
use crate::jmap::dispatcher::MethodError;
use crate::jmap::state::JmapContext;
use crate::jmap::store;

const MAILBOX_PROPERTIES: [&str; 11] = [
    "id",
    "name",
    "parentId",
    "role",
    "sortOrder",
    "totalEmails",
    "unreadEmails",
    "totalThreads",
    "unreadThreads",
    "myRights",
    "isSubscribed",
];

const SORT_ORDER_LIMIT: i64 = 1 << 31;
const FOLDER_PAGE_SIZE: i64 = 100;
const FOLDER_EMPTY_ROUNDS: usize = 5;

fn string_list(args: &Value, key: &str) -> Result<Option<Vec<String>>, MethodError> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Array(items)) => items
            .iter()
            .map(|v| v.as_str().map(str::to_string))
            .collect::<Option<Vec<_>>>()
            .map(Some)
            .ok_or_else(|| MethodError::invalid_args(format!("{} must be a list of strings", key))),
        Some(_) => Err(MethodError::invalid_args(format!("{} must be a list of strings", key))),
    }
}

fn requested_properties(args: &Value) -> Result<Option<Vec<String>>, MethodError> {
    let Some(properties) = string_list(args, "properties")? else {
        return Ok(None);
    };
    if let Some(bad) = properties.iter().find(|p| !MAILBOX_PROPERTIES.contains(&p.as_str())) {
        return Err(MethodError::invalid_args(format!("unknown property: {}", bad)));
    }
    Ok(Some(properties))
}

pub async fn get(ctx: &Arc<JmapContext>, args: Value) -> Result<Value, MethodError> {
    let account_id = ctx.require_account(&args).await?;
    let requested = string_list(&args, "ids")?;
    let properties = requested_properties(&args)?;
    let rows = store::all_mailboxes(&ctx.db);
    let view = MailboxView::load(&ctx.db);
    let mut out = Vec::new();
    let mut not_found = Vec::new();

    if let Some(ids) = requested {
        if ids.len() > super::MAX_OBJECTS_IN_GET {
            return Err(MethodError::new("requestTooLarge", "too many ids"));
        }
        for id in &ids {
            if let Some(r) = rows.iter().find(|r| &r.id == id) {
                out.push(serialize(r, &view, properties.as_deref()));
            } else {
                not_found.push(id.clone());
            }
        }
    } else {
        for r in &rows {
            out.push(serialize(r, &view, properties.as_deref()));
        }
    }

    let state = ctx.db.jmap_state_get("Mailbox").unwrap_or(0);
    Ok(json!({
        "accountId": account_id,
        "state": state.to_string(),
        "list": out,
        "notFound": not_found,
    }))
}

struct MailboxView {
    counts: HashMap<String, [u32; 4]>,
    prefs: HashMap<String, store::MailboxPrefs>,
}

impl MailboxView {
    fn load(db: &crate::db::Database) -> Self {
        Self {
            counts: db.mailbox_counts_by_folder().unwrap_or_default(),
            prefs: store::mailbox_prefs(db),
        }
    }

    fn sort_order(&self, r: &crate::db::JmapMailboxRow) -> i32 {
        self.prefs.get(&r.id).and_then(|p| p.sort_order).unwrap_or(r.sort_order)
    }

    fn is_subscribed(&self, r: &crate::db::JmapMailboxRow) -> bool {
        self.prefs.get(&r.id).and_then(|p| p.is_subscribed).unwrap_or(true)
    }
}

fn serialize(
    r: &crate::db::JmapMailboxRow,
    view: &MailboxView,
    properties: Option<&[String]>,
) -> Value {
    let [total, unread, total_threads, unread_threads] =
        view.counts.get(&r.folder_label).copied().unwrap_or([0; 4]);
    let custom = crate::folders::is_custom_label(&r.folder_label);
    let mut full = serde_json::Map::new();
    full.insert("id".to_string(), json!(r.id));
    full.insert("name".to_string(), json!(r.name));
    full.insert("parentId".to_string(), json!(r.parent_id));
    full.insert("role".to_string(), json!(r.role));
    full.insert("sortOrder".to_string(), json!(view.sort_order(r)));
    full.insert("totalEmails".to_string(), json!(total));
    full.insert("unreadEmails".to_string(), json!(unread));
    full.insert("totalThreads".to_string(), json!(total_threads));
    full.insert("unreadThreads".to_string(), json!(unread_threads));
    full.insert(
        "myRights".to_string(),
        json!({
            "mayReadItems": true,
            "mayAddItems": true,
            "mayRemoveItems": true,
            "maySetSeen": true,
            "maySetKeywords": true,
            "mayCreateChild": custom,
            "mayRename": custom,
            "mayDelete": custom,
            "maySubmit": true
        }),
    );
    full.insert("isSubscribed".to_string(), json!(view.is_subscribed(r)));
    match properties {
        None => Value::Object(full),
        Some(wanted) => Value::Object(
            full.into_iter()
                .filter(|(key, _)| key == "id" || wanted.contains(key))
                .collect(),
        ),
    }
}

struct MailboxEntry<'a> {
    row: &'a crate::db::JmapMailboxRow,
    sort_order: i32,
    is_subscribed: bool,
}

const MAX_FILTER_DEPTH: usize = 16;

fn unsupported_filter(message: impl Into<String>) -> MethodError {
    MethodError::new("unsupportedFilter", message)
}

fn validate_filter(filter: &Value, depth: usize) -> Result<(), MethodError> {
    if depth > MAX_FILTER_DEPTH {
        return Err(unsupported_filter("filter is nested too deeply"));
    }
    let Some(obj) = filter.as_object() else {
        return Err(MethodError::invalid_args("a filter must be an object"));
    };
    if let Some(operator) = obj.get("operator") {
        if !matches!(operator.as_str(), Some("AND" | "OR" | "NOT")) {
            return Err(MethodError::invalid_args("operator must be AND, OR or NOT"));
        }
        let Some(conditions) = obj.get("conditions").and_then(|v| v.as_array()) else {
            return Err(MethodError::invalid_args("conditions must be a list of filters"));
        };
        return conditions.iter().try_for_each(|c| validate_filter(c, depth + 1));
    }
    for (key, value) in obj {
        let valid = match key.as_str() {
            "parentId" | "role" => value.is_null() || value.is_string(),
            "name" => value.is_string(),
            "hasAnyRole" | "isSubscribed" => value.is_boolean(),
            _ => return Err(unsupported_filter(format!("unknown filter property: {}", key))),
        };
        if !valid {
            return Err(MethodError::invalid_args(format!("{} has the wrong type", key)));
        }
    }
    Ok(())
}

fn matches_filter(filter: &Value, entry: &MailboxEntry) -> bool {
    let Some(obj) = filter.as_object() else { return false };
    if let Some(operator) = obj.get("operator").and_then(|v| v.as_str()) {
        let conditions = obj.get("conditions").and_then(|v| v.as_array()).cloned().unwrap_or_default();
        let mut results = conditions.iter().map(|c| matches_filter(c, entry));
        return match operator {
            "AND" => results.all(|m| m),
            "OR" => results.any(|m| m),
            _ => !results.any(|m| m),
        };
    }
    obj.iter().all(|(key, value)| match key.as_str() {
        "parentId" => entry.row.parent_id.as_deref() == value.as_str(),
        "name" => entry
            .row
            .name
            .to_lowercase()
            .contains(&value.as_str().unwrap_or_default().to_lowercase()),
        "role" => entry.row.role.as_deref() == value.as_str(),
        "hasAnyRole" => entry.row.role.is_some() == value.as_bool().unwrap_or(false),
        "isSubscribed" => entry.is_subscribed == value.as_bool().unwrap_or(false),
        _ => false,
    })
}

fn parse_sort(sort: Option<&Value>) -> Result<Vec<(String, bool)>, MethodError> {
    let items = match sort {
        None | Some(Value::Null) => return Ok(Vec::new()),
        Some(Value::Array(items)) => items,
        Some(_) => return Err(MethodError::invalid_args("sort must be a list of comparators")),
    };
    let mut out = Vec::new();
    for item in items {
        let Some(property) = item.get("property").and_then(|v| v.as_str()) else {
            return Err(MethodError::invalid_args("a comparator needs a property"));
        };
        if !matches!(property, "sortOrder" | "name") {
            return Err(MethodError::new(
                "unsupportedSort",
                format!("cannot sort by {}", property),
            ));
        }
        let ascending = match item.get("isAscending") {
            None | Some(Value::Null) => true,
            Some(v) => v
                .as_bool()
                .ok_or_else(|| MethodError::invalid_args("isAscending must be a boolean"))?,
        };
        match item.get("collation").and_then(|v| v.as_str()) {
            None | Some("i;ascii-casemap") | Some("i;unicode-casemap") => {}
            Some(other) => {
                return Err(MethodError::new(
                    "unsupportedSort",
                    format!("unsupported collation: {}", other),
                ))
            }
        }
        out.push((property.to_string(), ascending));
    }
    Ok(out)
}

fn compare_entries(
    a: &MailboxEntry,
    b: &MailboxEntry,
    sort: &[(String, bool)],
) -> std::cmp::Ordering {
    let by = |property: &str| match property {
        "sortOrder" => a.sort_order.cmp(&b.sort_order),
        _ => a.row.name.to_lowercase().cmp(&b.row.name.to_lowercase()),
    };
    for (property, ascending) in sort {
        let ord = by(property);
        let ord = if *ascending { ord } else { ord.reverse() };
        if ord != std::cmp::Ordering::Equal {
            return ord;
        }
    }
    by("sortOrder")
        .then_with(|| by("name"))
        .then_with(|| a.row.id.cmp(&b.row.id))
}

fn optional_bool(args: &Value, key: &str) -> Result<bool, MethodError> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(false),
        Some(Value::Bool(b)) => Ok(*b),
        Some(_) => Err(MethodError::invalid_args(format!("{} must be a boolean", key))),
    }
}

pub async fn query(ctx: &Arc<JmapContext>, args: Value) -> Result<Value, MethodError> {
    let account_id = ctx.require_account(&args).await?;
    let filter = args.get("filter").filter(|f| !f.is_null());
    if let Some(filter) = filter {
        validate_filter(filter, 0)?;
    }
    let sort = parse_sort(args.get("sort"))?;
    let sort_as_tree = optional_bool(&args, "sortAsTree")?;
    let filter_as_tree = optional_bool(&args, "filterAsTree")?;
    let calculate_total = optional_bool(&args, "calculateTotal")?;
    let limit = match args.get("limit") {
        None | Some(Value::Null) => None,
        Some(v) => match v.as_u64() {
            Some(n) => Some(n as usize),
            None => return Err(MethodError::invalid_args("limit must not be negative")),
        },
    };
    let position = match args.get("position") {
        None | Some(Value::Null) => 0,
        Some(v) => v
            .as_i64()
            .ok_or_else(|| MethodError::invalid_args("position must be an integer"))?,
    };
    let anchor = match args.get("anchor") {
        None | Some(Value::Null) => None,
        Some(v) => Some(
            v.as_str()
                .ok_or_else(|| MethodError::invalid_args("anchor must be a string"))?,
        ),
    };
    let anchor_offset = match args.get("anchorOffset") {
        None | Some(Value::Null) => 0,
        Some(v) => v
            .as_i64()
            .ok_or_else(|| MethodError::invalid_args("anchorOffset must be an integer"))?,
    };

    let rows = store::all_mailboxes(&ctx.db);
    let view = MailboxView::load(&ctx.db);
    let all: Vec<MailboxEntry> = rows
        .iter()
        .map(|row| MailboxEntry {
            row,
            sort_order: view.sort_order(row),
            is_subscribed: view.is_subscribed(row),
        })
        .collect();
    let matching: std::collections::HashSet<&str> = all
        .iter()
        .filter(|e| filter.is_none_or(|f| matches_filter(f, e)))
        .map(|e| e.row.id.as_str())
        .collect();
    let by_id: HashMap<&str, &MailboxEntry> = all.iter().map(|e| (e.row.id.as_str(), e)).collect();
    let mut kept: Vec<&MailboxEntry> = all
        .iter()
        .filter(|e| matching.contains(e.row.id.as_str()))
        .filter(|e| {
            !filter_as_tree || {
                let mut parent = e.row.parent_id.as_deref();
                let mut depth = 0;
                loop {
                    match parent {
                        None => break true,
                        Some(p) if matching.contains(p) && depth < all.len() => {
                            parent = by_id.get(p).and_then(|x| x.row.parent_id.as_deref());
                            depth += 1;
                        }
                        Some(_) => break false,
                    }
                }
            }
        })
        .collect();
    kept.sort_by(|a, b| compare_entries(a, b, &sort));
    let ordered: Vec<&MailboxEntry> = if sort_as_tree {
        let included: std::collections::HashSet<&str> = kept.iter().map(|e| e.row.id.as_str()).collect();
        let nearest_parent = |e: &MailboxEntry| -> Option<String> {
            let mut parent = e.row.parent_id.as_deref();
            for _ in 0..=all.len() {
                let p = parent?;
                if included.contains(p) {
                    return Some(p.to_string());
                }
                parent = by_id.get(p).and_then(|x| x.row.parent_id.as_deref());
            }
            None
        };
        let mut children: HashMap<Option<String>, Vec<&MailboxEntry>> = HashMap::new();
        for e in &kept {
            children.entry(nearest_parent(e)).or_default().push(e);
        }
        let mut out = Vec::with_capacity(kept.len());
        let mut stack: Vec<&MailboxEntry> = children.remove(&None).unwrap_or_default();
        stack.reverse();
        while let Some(e) = stack.pop() {
            out.push(e);
            if let Some(mut kids) = children.remove(&Some(e.row.id.clone())) {
                kids.reverse();
                stack.extend(kids);
            }
        }
        out
    } else {
        kept
    };

    let total = ordered.len();
    let start = match anchor {
        Some(anchor) => {
            let index = ordered
                .iter()
                .position(|e| e.row.id == anchor)
                .ok_or_else(|| MethodError::new("anchorNotFound", "anchor is not in the results"))?;
            (index as i64).saturating_add(anchor_offset).max(0)
        }
        None if position < 0 => (total as i64).saturating_add(position).max(0),
        None => position,
    };
    let start = (start as usize).min(total);
    let end = limit.map_or(total, |l| start.saturating_add(l).min(total));
    let ids: Vec<&str> = ordered[start..end].iter().map(|e| e.row.id.as_str()).collect();
    let state = ctx.db.jmap_state_get("Mailbox").unwrap_or(0);
    let mut out = json!({
        "accountId": account_id,
        "queryState": state.to_string(),
        "canCalculateChanges": false,
        "position": start,
        "ids": ids,
    });
    if calculate_total {
        out["total"] = json!(total);
    }
    Ok(out)
}

pub async fn changes(ctx: &Arc<JmapContext>, args: Value) -> Result<Value, MethodError> {
    let account_id = ctx.require_account(&args).await?;
    let since_state = args
        .get("sinceState")
        .and_then(|v| v.as_str())
        .ok_or_else(|| MethodError::invalid_args("sinceState required"))?;
    let max_changes = crate::jmap::methods::max_changes_arg(&args)?;
    let current = ctx.db.jmap_state_get("Mailbox").unwrap_or(0);
    let since = match since_state.parse::<i64>() {
        Ok(n) if (0..=current).contains(&n) => n,
        _ => {
            return Err(MethodError::new(
                "cannotCalculateChanges",
                "sinceState is not a state this server knows",
            ))
        }
    };
    let (entries, partial_state, too_old, has_more) = ctx
        .db
        .jmap_changes_since_limited("Mailbox", since, max_changes)
        .map_err(|e| MethodError::new("serverError", e))?;
    if too_old {
        return Err(MethodError::new(
            "cannotCalculateChanges",
            "sinceState too old",
        ));
    }
    let new_state = if has_more { partial_state } else { current };
    let (created, updated, destroyed) = partition_ops(entries);
    Ok(json!({
        "accountId": account_id,
        "oldState": since.to_string(),
        "newState": new_state.to_string(),
        "hasMoreChanges": has_more,
        "created": created,
        "updated": updated,
        "destroyed": destroyed,
        "updatedProperties": null
    }))
}

pub fn partition_ops(entries: Vec<(String, String)>) -> (Vec<String>, Vec<String>, Vec<String>) {
    let mut effective: std::collections::HashMap<String, String> = std::collections::HashMap::new();
    for (id, op) in entries {
        let current = effective.get(&id).map(|s| s.as_str());
        match (current, op.as_str()) {
            (_, "destroyed") => { effective.insert(id, "destroyed".to_string()); }
            (Some("destroyed"), _) => {}
            (Some("created"), "updated") => {}
            _ => { effective.insert(id, op); }
        }
    }
    let mut created = Vec::new();
    let mut updated = Vec::new();
    let mut destroyed = Vec::new();
    for (id, op) in effective {
        match op.as_str() {
            "created" => created.push(id),
            "updated" => updated.push(id),
            "destroyed" => destroyed.push(id),
            _ => {}
        }
    }
    (created, updated, destroyed)
}

enum MailboxRef {
    System,
    Custom(String),
    Unknown,
}

fn resolve_mailbox_ref(
    ctx: &JmapContext,
    id: &str,
    created_ids: &HashMap<String, String>,
) -> MailboxRef {
    let id = match id.strip_prefix('#') {
        Some(creation_id) => match created_ids.get(creation_id) {
            Some(real) => real.as_str(),
            None => return MailboxRef::Unknown,
        },
        None => id,
    };
    match store::mailbox_id_to_label_map(&ctx.db).get(id) {
        Some(label) => match crate::folders::token_of_label(label) {
            Some(token) => MailboxRef::Custom(token.to_string()),
            None => MailboxRef::System,
        },
        None => MailboxRef::Unknown,
    }
}

fn invalid_property(property: &str, description: &str) -> Value {
    json!({
        "type": "invalidProperties",
        "properties": [property],
        "description": description
    })
}

fn parse_parent(
    ctx: &JmapContext,
    value: &Value,
    created_ids: &HashMap<String, String>,
) -> Result<Option<String>, Value> {
    if value.is_null() {
        return Ok(None);
    }
    let Some(id) = value.as_str() else {
        return Err(invalid_property("parentId", "parentId must be a mailbox id or null"));
    };
    match resolve_mailbox_ref(ctx, id, created_ids) {
        MailboxRef::Custom(token) => Ok(Some(token)),
        MailboxRef::System => Err(invalid_property(
            "parentId",
            "system mailboxes cannot contain other mailboxes",
        )),
        MailboxRef::Unknown => Err(FolderOpError::ParentNotFound.jmap_set_error()),
    }
}

fn check_name(name: &str) -> Result<(), Value> {
    crate::folders::validate_name(name.trim()).map_err(|msg| invalid_property("name", msg))
}

#[derive(Debug, Default)]
struct PrefsPatch {
    sort_order: Option<i32>,
    is_subscribed: Option<bool>,
}

fn check_properties(
    props: &serde_json::Map<String, Value>,
    current_role: Option<&str>,
) -> Result<PrefsPatch, Value> {
    let mut prefs = PrefsPatch::default();
    for (key, value) in props {
        match key.as_str() {
            "name" | "parentId" => {}
            "role" => {
                let unchanged = match value {
                    Value::Null => current_role.is_none(),
                    Value::String(role) => current_role == Some(role.as_str()),
                    _ => false,
                };
                if !unchanged {
                    return Err(invalid_property(
                        "role",
                        "the role of a mailbox cannot be set or removed",
                    ));
                }
            }
            "sortOrder" => match value.as_i64().filter(|n| (0..SORT_ORDER_LIMIT).contains(n)) {
                Some(n) => prefs.sort_order = Some(n as i32),
                None => {
                    return Err(invalid_property(
                        "sortOrder",
                        "sortOrder must be an integer from 0 to 2147483647",
                    ))
                }
            },
            "isSubscribed" => match value.as_bool() {
                Some(b) => prefs.is_subscribed = Some(b),
                None => return Err(invalid_property("isSubscribed", "isSubscribed must be a boolean")),
            },
            _ => return Err(invalid_property(key, "this property cannot be set")),
        }
    }
    Ok(prefs)
}

async fn create_mailbox(
    ctx: &JmapContext,
    access_token: &str,
    identity_key: Option<&str>,
    props: &Value,
    created_ids: &HashMap<String, String>,
) -> Result<(String, PrefsPatch), Value> {
    let Some(props) = props.as_object() else {
        return Err(invalid_property("name", "mailbox must be an object"));
    };
    let prefs = check_properties(props, None)?;
    let Some(name) = props.get("name").and_then(|v| v.as_str()) else {
        return Err(invalid_property("name", "name is required"));
    };
    check_name(name)?;
    let parent = parse_parent(ctx, props.get("parentId").unwrap_or(&Value::Null), created_ids)?;
    let identity_key = identity_key.ok_or_else(|| FolderOpError::Locked.jmap_set_error())?;
    let token = crate::folder_ops::create(
        &ctx.db,
        &ctx.client,
        access_token,
        identity_key,
        name,
        parent.as_deref(),
    )
    .await
    .map_err(|e| e.jmap_set_error())?;
    Ok((token, prefs))
}

async fn update_mailbox(
    ctx: &JmapContext,
    access_token: &str,
    identity_key: Option<&str>,
    id: &str,
    patch: &Value,
    created_ids: &HashMap<String, String>,
) -> Result<PrefsPatch, Value> {
    let Some(patch) = patch.as_object() else {
        return Err(json!({"type": "invalidPatch", "description": "patch must be an object"}));
    };
    let target = resolve_mailbox_ref(ctx, id, created_ids);
    let current_role = match &target {
        MailboxRef::System => {
            let real = id
                .strip_prefix('#')
                .and_then(|c| created_ids.get(c).map(|s| s.as_str()))
                .unwrap_or(id);
            store::all_mailboxes(&ctx.db)
                .into_iter()
                .find(|r| r.id == real)
                .and_then(|r| r.role)
        }
        _ => None,
    };
    let prefs = check_properties(patch, current_role.as_deref())?;
    let changes_folder = patch.contains_key("name") || patch.contains_key("parentId");
    let token = match target {
        MailboxRef::Unknown => return Err(FolderOpError::NotFound.jmap_set_error()),
        _ if !changes_folder => return Ok(prefs),
        MailboxRef::System => return Err(FolderOpError::SystemMailbox.jmap_set_error()),
        MailboxRef::Custom(token) => token,
    };
    let name = match patch.get("name") {
        None => None,
        Some(v) => Some(
            v.as_str()
                .ok_or_else(|| invalid_property("name", "name must be a string"))
                .and_then(|n| check_name(n).map(|_| n))?,
        ),
    };
    let parent = match patch.get("parentId") {
        None => None,
        Some(v) => Some(parse_parent(ctx, v, created_ids)?),
    };
    let identity_key = identity_key.ok_or_else(|| FolderOpError::Locked.jmap_set_error())?;
    crate::folder_ops::update(
        &ctx.db,
        &ctx.client,
        access_token,
        identity_key,
        &token,
        name,
        parent.as_ref().map(|p| p.as_deref()),
    )
    .await
    .map_err(|e| e.jmap_set_error())?;
    Ok(prefs)
}

#[derive(Default)]
struct Destroyed {
    moved: bool,
    removed_emails: Vec<String>,
}

fn server_fail(description: String) -> Value {
    json!({"type": "serverFail", "description": description})
}

async fn folder_email_ids(ctx: &JmapContext, access_token: &str, token: &str) -> Result<Vec<String>, String> {
    let mut seen: HashSet<String> = HashSet::new();
    let mut ids = Vec::new();
    let mut offset = 0;
    loop {
        let page = ctx
            .client
            .list_folder_mail_with(access_token, token, FOLDER_PAGE_SIZE, offset, false)
            .await
            .map_err(|e| e.to_string())?;
        offset += page.items.len() as i64;
        let mut advanced = false;
        for item in page.items {
            if !seen.insert(item.id.clone()) {
                continue;
            }
            advanced = true;
            if item.is_spam != Some(true) {
                ids.push(item.id);
            }
        }
        if !page.has_more {
            return Ok(ids);
        }
        if !advanced {
            return Err("the server did not list every message in this mailbox".to_string());
        }
    }
}

async fn remove_folder_emails(
    ctx: &JmapContext,
    access_token: &str,
    token: &str,
    removed: &mut Vec<String>,
) -> Result<(), String> {
    for _ in 0..FOLDER_EMPTY_ROUNDS {
        let message_ids = folder_email_ids(ctx, access_token, token).await?;
        if message_ids.is_empty() {
            return Ok(());
        }
        for message_id in message_ids {
            match ctx.client.delete_mail_item_permanent(access_token, &message_id).await {
                Ok(()) => {}
                Err(crate::error::BridgeError::Api(ref msg)) if msg.starts_with("404") => {}
                Err(e) => return Err(e.to_string()),
            }
            ctx.db.delete_message_by_aster_id(&message_id)?;
            if !removed.contains(&message_id) {
                removed.push(message_id);
            }
        }
    }
    Err("this mailbox still holds messages, try again".to_string())
}

async fn destroy_mailbox(
    ctx: &JmapContext,
    access_token: &str,
    id: &str,
    remove_emails: bool,
    created_ids: &HashMap<String, String>,
) -> Result<Destroyed, (Value, Destroyed)> {
    let mut outcome = Destroyed::default();
    let token = match resolve_mailbox_ref(ctx, id, created_ids) {
        MailboxRef::Unknown => return Err((FolderOpError::NotFound.jmap_set_error(), outcome)),
        MailboxRef::System => return Err((FolderOpError::SystemMailbox.jmap_set_error(), outcome)),
        MailboxRef::Custom(token) => token,
    };
    let folders = match ctx.db.list_custom_folders() {
        Ok(folders) => folders,
        Err(e) => return Err((FolderOpError::Server(e).jmap_set_error(), outcome)),
    };
    if crate::folder_ops::has_children(&folders, &token) {
        return Err((FolderOpError::HasChildren.jmap_set_error(), outcome));
    }
    let label = crate::folders::folder_label(&token);
    let cached = match ctx.db.count_cached_messages(&label) {
        Ok(cached) => cached,
        Err(e) => return Err((server_fail(e), outcome)),
    };
    if remove_emails {
        let emptied = remove_folder_emails(ctx, access_token, &token, &mut outcome.removed_emails).await;
        if let Err(e) = emptied {
            return Err((server_fail(e), outcome));
        }
    } else if cached > 0 {
        return Err((
            json!({
                "type": "mailboxHasEmail",
                "description": "move or delete the messages in this mailbox first"
            }),
            outcome,
        ));
    }
    match crate::folder_ops::delete(&ctx.db, &ctx.client, access_token, &token).await {
        Ok(moved) => {
            outcome.moved = !moved.is_empty();
            Ok(outcome)
        }
        Err(e) => Err((e.jmap_set_error(), outcome)),
    }
}

fn created_mailbox(db: &crate::db::Database, id: &str, submitted_name: &str) -> Value {
    let rows = store::all_mailboxes(db);
    let Some(row) = rows.iter().find(|r| r.id == id) else {
        return json!({"id": id});
    };
    let mut out = serialize(row, &MailboxView::load(db), None);
    if let Some(map) = out.as_object_mut() {
        map.remove("parentId");
        if map.get("name").and_then(|n| n.as_str()) == Some(submitted_name) {
            map.remove("name");
        }
    }
    out
}

fn object_arg(args: &Value, key: &str) -> Result<serde_json::Map<String, Value>, MethodError> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(Default::default()),
        Some(Value::Object(map)) => Ok(map.clone()),
        Some(_) => Err(MethodError::invalid_args(format!("{} must be an object", key))),
    }
}

fn optional_map(map: serde_json::Map<String, Value>) -> Value {
    if map.is_empty() {
        Value::Null
    } else {
        Value::Object(map)
    }
}

fn creation_order(creates: &serde_json::Map<String, Value>) -> Vec<&String> {
    let parent_of = |props: &Value| {
        props
            .get("parentId")
            .and_then(|v| v.as_str())
            .and_then(|p| p.strip_prefix('#'))
            .filter(|p| creates.contains_key(*p))
            .map(str::to_string)
    };
    let mut pending: Vec<&String> = creates.keys().collect();
    let mut done: std::collections::HashSet<&str> = std::collections::HashSet::new();
    let mut ordered = Vec::with_capacity(pending.len());
    while !pending.is_empty() {
        let (ready, waiting): (Vec<&String>, Vec<&String>) = pending.into_iter().partition(|k| {
            parent_of(&creates[*k]).is_none_or(|p| done.contains(p.as_str()))
        });
        if ready.is_empty() {
            ordered.extend(waiting);
            break;
        }
        for k in ready {
            done.insert(k.as_str());
            ordered.push(k);
        }
        pending = waiting;
    }
    ordered
}

fn apply_prefs(
    db: &crate::db::Database,
    prefs: &mut HashMap<String, store::MailboxPrefs>,
    id: &str,
    patch: &PrefsPatch,
) -> bool {
    if patch.sort_order.is_none() && patch.is_subscribed.is_none() {
        return false;
    }
    let default_sort = store::all_mailboxes(db)
        .iter()
        .find(|r| r.id == id)
        .map(|r| r.sort_order);
    let entry = prefs.entry(id.to_string()).or_default();
    let before = (entry.sort_order.or(default_sort), entry.is_subscribed.unwrap_or(true));
    if let Some(n) = patch.sort_order {
        entry.sort_order = Some(n);
    }
    if let Some(b) = patch.is_subscribed {
        entry.is_subscribed = Some(b);
    }
    before != (entry.sort_order.or(default_sort), entry.is_subscribed.unwrap_or(true))
}

pub async fn set(
    ctx: &Arc<JmapContext>,
    args: Value,
    created_ids_out: &mut HashMap<String, String>,
) -> Result<Value, MethodError> {
    let account_id = ctx.require_account(&args).await?;
    let old_state = ctx.db.jmap_state_get("Mailbox").unwrap_or(0);
    match args.get("ifInState") {
        None | Some(Value::Null) => {}
        Some(Value::String(expected)) => {
            if *expected != old_state.to_string() {
                return Err(MethodError::new("stateMismatch", "mailbox state has changed"));
            }
        }
        Some(_) => return Err(MethodError::invalid_args("ifInState must be a string")),
    }

    let creates = object_arg(&args, "create")?;
    let updates = object_arg(&args, "update")?;
    let destroys = string_list(&args, "destroy")?.unwrap_or_default();
    if creates.len() + updates.len() + destroys.len() > super::MAX_OBJECTS_IN_SET {
        return Err(MethodError::new(
            "requestTooLarge",
            format!("exceeds maxObjectsInSet ({})", super::MAX_OBJECTS_IN_SET),
        ));
    }
    let remove_emails = optional_bool(&args, "onDestroyRemoveEmails")?;

    let (access_token, identity_key) = {
        let s = ctx.session.read().await;
        (s.access_token.to_string(), s.identity_key.clone())
    };
    let before = ctx
        .db
        .list_custom_folders()
        .map_err(|e| MethodError::new("serverFail", e))?;
    let mut prefs = store::mailbox_prefs(&ctx.db);
    let mut prefs_dirty = false;
    let mut prefs_changed: Vec<String> = Vec::new();

    let mut created = serde_json::Map::new();
    let mut not_created = serde_json::Map::new();
    for creation_id in creation_order(&creates) {
        let props = &creates[creation_id];
        match create_mailbox(ctx, &access_token, identity_key.as_deref(), props, created_ids_out)
            .await
        {
            Ok((token, patch)) => {
                let id = crate::folders::jmap_mailbox_id(&token);
                created_ids_out.insert(creation_id.clone(), id.clone());
                prefs_dirty |= apply_prefs(&ctx.db, &mut prefs, &id, &patch);
                let submitted = props.get("name").and_then(|v| v.as_str()).unwrap_or_default();
                created.insert(creation_id.clone(), created_mailbox(&ctx.db, &id, submitted));
            }
            Err(err) => {
                not_created.insert(creation_id.clone(), err);
            }
        }
    }

    let mut updated = serde_json::Map::new();
    let mut not_updated = serde_json::Map::new();
    for (id, patch) in &updates {
        match update_mailbox(ctx, &access_token, identity_key.as_deref(), id, patch, created_ids_out)
            .await
        {
            Ok(patch) => {
                let real = id
                    .strip_prefix('#')
                    .and_then(|c| created_ids_out.get(c).cloned())
                    .unwrap_or_else(|| id.clone());
                if apply_prefs(&ctx.db, &mut prefs, &real, &patch) {
                    prefs_dirty = true;
                    prefs_changed.push(real);
                }
                updated.insert(id.clone(), Value::Null);
            }
            Err(err) => {
                not_updated.insert(id.clone(), err);
            }
        }
    }

    let mut destroyed: Vec<String> = Vec::new();
    let mut not_destroyed = serde_json::Map::new();
    let mut emails_moved = false;
    let mut emails_removed: Vec<String> = Vec::new();
    for id in &destroys {
        match destroy_mailbox(ctx, &access_token, id, remove_emails, created_ids_out).await {
            Ok(outcome) => {
                emails_moved |= outcome.moved;
                emails_removed.extend(outcome.removed_emails);
                let real = id
                    .strip_prefix('#')
                    .and_then(|c| created_ids_out.get(c).cloned())
                    .unwrap_or_else(|| id.clone());
                prefs_dirty |= prefs.remove(&real).is_some();
                prefs_changed.retain(|p| *p != real);
                destroyed.push(id.clone());
            }
            Err((err, partial)) => {
                emails_removed.extend(partial.removed_emails);
                not_destroyed.insert(id.clone(), err);
            }
        }
    }

    let after = ctx
        .db
        .list_custom_folders()
        .map_err(|e| MethodError::new("serverFail", e))?;
    if prefs_dirty {
        if let Err(e) = store::save_mailbox_prefs(&ctx.db, &prefs) {
            tracing::warn!("could not save mailbox preferences: {}", e);
        }
    }
    let mailboxes_changed = crate::sync::poller::record_mailbox_diff(&ctx.db, &before, &after);
    if !prefs_changed.is_empty() {
        let refs: Vec<&str> = prefs_changed.iter().map(|s| s.as_str()).collect();
        let _ = ctx.db.jmap_record_updated_batch("Mailbox", &refs);
    }
    let emails_changed = emails_moved || !emails_removed.is_empty();
    if !emails_removed.is_empty() {
        let refs: Vec<&str> = emails_removed.iter().map(|s| s.as_str()).collect();
        let _ = ctx.db.jmap_record_destroyed_batch("Email", &refs);
    }
    if emails_changed {
        let _ = ctx.db.jmap_state_bump("Mailbox");
    }
    let new_state = ctx.db.jmap_state_get("Mailbox").unwrap_or(old_state);
    if mailboxes_changed || emails_changed || !prefs_changed.is_empty() {
        let mut changed = HashMap::new();
        changed.insert("Mailbox".to_string(), new_state.to_string());
        if emails_changed {
            let email_state = ctx.db.jmap_state_get("Email").unwrap_or(0);
            changed.insert("Email".to_string(), email_state.to_string());
        }
        if !emails_removed.is_empty() {
            let thread_state = ctx.db.jmap_state_get("Thread").unwrap_or(0);
            changed.insert("Thread".to_string(), thread_state.to_string());
        }
        let _ = ctx
            .broadcaster
            .send(crate::jmap::state::StateChange { changed });
        crate::sync::poller::try_kick_sync();
    }

    Ok(json!({
        "accountId": account_id,
        "oldState": old_state.to_string(),
        "newState": new_state.to_string(),
        "created": optional_map(created),
        "updated": optional_map(updated),
        "destroyed": if destroyed.is_empty() { Value::Null } else { json!(destroyed) },
        "notCreated": optional_map(not_created),
        "notUpdated": optional_map(not_updated),
        "notDestroyed": optional_map(not_destroyed),
    }))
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
        let db = Arc::new(Database::open_with_key(dir.path(), &[5u8; 32]).unwrap());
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

    fn add_msg(ctx: &Arc<JmapContext>, id: &str, folder: &str, seen: bool) {
        ctx.db
            .upsert_cached_message(id, folder, Some("s"), Some("a@b.com"), Some("c@d.com"), Some("2026-01-01T00:00:00Z"), 10, Some("body"), Some("{}"))
            .unwrap();
        if seen {
            ctx.db.set_message_flags_by_id(id, 1).unwrap();
        }
    }

    #[tokio::test]
    async fn get_returns_all_six_fixed_mailboxes() {
        let (ctx, _d) = test_ctx();
        let res = ok(get(&ctx, json!({})).await);
        let list = res["list"].as_array().unwrap();
        assert_eq!(list.len(), 6);
        let names: Vec<&str> = list.iter().map(|m| m["name"].as_str().unwrap()).collect();
        for expected in ["Inbox", "Sent", "Drafts", "Trash", "Junk", "Archive"] {
            assert!(names.contains(&expected), "missing {}", expected);
        }
    }

    #[tokio::test]
    async fn get_by_ids_filters_and_reports_not_found() {
        let (ctx, _d) = test_ctx();
        let res = ok(get(&ctx, json!({"ids": ["mbx_inbox", "ghost"]})).await);
        assert_eq!(res["list"].as_array().unwrap().len(), 1);
        assert_eq!(res["list"][0]["id"], json!("mbx_inbox"));
        assert_eq!(res["notFound"], json!(["ghost"]));
    }

    #[tokio::test]
    async fn get_counts_reflect_messages_and_unread() {
        let (ctx, _d) = test_ctx();
        add_msg(&ctx, "m1", "inbox", false);
        add_msg(&ctx, "m2", "inbox", true);
        let res = ok(get(&ctx, json!({"ids": ["mbx_inbox"]})).await);
        let mbx = &res["list"][0];
        assert_eq!(mbx["totalEmails"], json!(2));
        assert_eq!(mbx["unreadEmails"], json!(1));
    }

    #[tokio::test]
    async fn get_rejects_too_many_ids() {
        let (ctx, _d) = test_ctx();
        let ids: Vec<String> = (0..501).map(|i| i.to_string()).collect();
        assert_eq!(err_kind(get(&ctx, json!({"ids": ids})).await), "requestTooLarge");
    }

    #[tokio::test]
    async fn get_my_rights_shape() {
        let (ctx, _d) = test_ctx();
        let res = ok(get(&ctx, json!({"ids": ["mbx_inbox"]})).await);
        let rights = &res["list"][0]["myRights"];
        assert_eq!(rights["mayReadItems"], json!(true));
        assert_eq!(rights["mayCreateChild"], json!(false));
        assert_eq!(rights["mayDelete"], json!(false));
    }

    #[tokio::test]
    async fn query_returns_all_ids() {
        let (ctx, _d) = test_ctx();
        let res = ok(query(&ctx, json!({})).await);
        assert!(res.get("total").is_none());
        assert_eq!(res["ids"].as_array().unwrap().len(), 6);
        assert_eq!(res["canCalculateChanges"], json!(false));
    }

    #[tokio::test]
    async fn changes_requires_since_state() {
        let (ctx, _d) = test_ctx();
        assert_eq!(err_kind(changes(&ctx, json!({})).await), "invalidArguments");
    }

    #[tokio::test]
    async fn changes_reports_created_updated_destroyed() {
        let (ctx, _d) = test_ctx();
        ctx.db.jmap_change_log_append("Mailbox", 1, "x", "created").unwrap();
        ctx.db.jmap_change_log_append("Mailbox", 2, "y", "updated").unwrap();
        ctx.db.jmap_change_log_append("Mailbox", 3, "z", "destroyed").unwrap();
        let res = ok(changes(&ctx, json!({"sinceState": "0"})).await);
        assert_eq!(res["created"], json!(["x"]));
        assert_eq!(res["updated"], json!(["y"]));
        assert_eq!(res["destroyed"], json!(["z"]));
    }

    #[tokio::test]
    async fn set_rejects_system_mailbox_changes_without_calling_the_server() {
        let (ctx, _d) = test_ctx();
        let mut created_ids = HashMap::new();
        let res = ok(set(
            &ctx,
            json!({
                "update": {"mbx_inbox": {"name": "Renamed"}},
                "destroy": ["mbx_trash", "ghost"]
            }),
            &mut created_ids,
        )
        .await);
        assert_eq!(res["notUpdated"]["mbx_inbox"]["type"], json!("forbidden"));
        assert_eq!(res["notDestroyed"]["mbx_trash"]["type"], json!("forbidden"));
        assert_eq!(res["notDestroyed"]["ghost"]["type"], json!("notFound"));
        assert_eq!(res["created"], Value::Null);
    }

    #[tokio::test]
    async fn set_accepts_subscription_changes_on_system_mailboxes() {
        let (ctx, _d) = test_ctx();
        let mut created_ids = HashMap::new();
        let res = ok(set(
            &ctx,
            json!({"update": {"mbx_inbox": {"isSubscribed": true}}}),
            &mut created_ids,
        )
        .await);
        assert!(res["updated"].as_object().unwrap().contains_key("mbx_inbox"));
    }

    #[tokio::test]
    async fn set_create_validates_before_needing_keys() {
        let (ctx, _d) = test_ctx();
        let mut created_ids = HashMap::new();
        let res = ok(set(
            &ctx,
            json!({"create": {
                "a": {"name": "Projects"},
                "b": {"name": ""},
                "c": {"name": "Child", "parentId": "mbx_inbox"},
                "d": {"name": "Bad", "totalEmails": 3},
                "e": {"name": "Lost", "parentId": "#missing"}
            }}),
            &mut created_ids,
        )
        .await);
        assert_eq!(res["notCreated"]["a"]["type"], json!("forbidden"));
        assert_eq!(res["notCreated"]["b"]["type"], json!("invalidProperties"));
        assert_eq!(res["notCreated"]["c"]["properties"], json!(["parentId"]));
        assert_eq!(res["notCreated"]["d"]["properties"], json!(["totalEmails"]));
        assert_eq!(res["notCreated"]["e"]["properties"], json!(["parentId"]));
        assert!(created_ids.is_empty());
    }

    #[tokio::test]
    async fn set_destroy_refuses_folders_with_children_or_mail() {
        let (ctx, _d) = test_ctx();
        for (token, parent) in [("tok_p", None), ("tok_c", Some("tok_p")), ("tok_m", None)] {
            ctx.db
                .upsert_custom_folder(&crate::db::CustomFolder {
                    label_token: token.to_string(),
                    server_id: format!("srv-{}", token),
                    name: token.to_string(),
                    parent_token: parent.map(str::to_string),
                    sort_order: 0,
                    created_at: None,
                })
                .unwrap();
        }
        add_msg(&ctx, "m1", "folder:tok_m", false);
        let parent_id = crate::folders::jmap_mailbox_id("tok_p");
        let mail_id = crate::folders::jmap_mailbox_id("tok_m");
        let mut created_ids = HashMap::new();
        let res = ok(set(
            &ctx,
            json!({"destroy": [parent_id.clone(), mail_id.clone()]}),
            &mut created_ids,
        )
        .await);
        assert_eq!(res["notDestroyed"][&parent_id]["type"], json!("mailboxHasChild"));
        assert_eq!(res["notDestroyed"][&mail_id]["type"], json!("mailboxHasEmail"));
    }

    #[tokio::test]
    async fn set_rejects_stale_if_in_state() {
        let (ctx, _d) = test_ctx();
        let mut created_ids = HashMap::new();
        assert_eq!(
            err_kind(set(&ctx, json!({"ifInState": "999"}), &mut created_ids).await),
            "stateMismatch"
        );
    }

    #[tokio::test]
    async fn get_lists_custom_folders_with_parent_ids_and_rights() {
        let (ctx, _d) = test_ctx();
        for (token, name, parent) in [("tok_p", "Projects", None), ("tok_c", "Q3", Some("tok_p"))] {
            ctx.db
                .upsert_custom_folder(&crate::db::CustomFolder {
                    label_token: token.to_string(),
                    server_id: format!("srv-{}", token),
                    name: name.to_string(),
                    parent_token: parent.map(str::to_string),
                    sort_order: 0,
                    created_at: None,
                })
                .unwrap();
        }
        let res = ok(get(&ctx, json!({})).await);
        let list = res["list"].as_array().unwrap();
        assert_eq!(list.len(), 8);
        let child = list.iter().find(|m| m["name"] == json!("Q3")).unwrap();
        assert_eq!(child["parentId"], json!(crate::folders::jmap_mailbox_id("tok_p")));
        assert_eq!(child["role"], Value::Null);
        assert_eq!(child["myRights"]["mayRename"], json!(true));
        let parent = list.iter().find(|m| m["name"] == json!("Projects")).unwrap();
        assert_eq!(parent["parentId"], Value::Null);
    }

    fn add_custom(ctx: &Arc<JmapContext>, token: &str, name: &str, parent: Option<&str>) -> String {
        ctx.db
            .upsert_custom_folder(&crate::db::CustomFolder {
                label_token: token.to_string(),
                server_id: format!("srv-{}", token),
                name: name.to_string(),
                parent_token: parent.map(str::to_string),
                sort_order: 0,
                created_at: None,
            })
            .unwrap();
        crate::folders::jmap_mailbox_id(token)
    }

    fn set_thread(ctx: &Arc<JmapContext>, id: &str, thread: &str) {
        ctx.db
            .with_conn(|conn| {
                conn.execute(
                    "UPDATE message_cache SET thread_id = ?1 WHERE aster_id = ?2",
                    rusqlite::params![thread, id],
                )?;
                Ok(())
            })
            .unwrap();
    }

    #[tokio::test]
    async fn get_serves_the_registered_role_names() {
        let (ctx, _d) = test_ctx();
        let res = ok(get(&ctx, json!({})).await);
        let roles: HashMap<String, String> = res["list"]
            .as_array()
            .unwrap()
            .iter()
            .map(|m| {
                (
                    m["name"].as_str().unwrap().to_string(),
                    m["role"].as_str().unwrap().to_string(),
                )
            })
            .collect();
        assert_eq!(roles["Inbox"], "inbox");
        assert_eq!(roles["Archive"], "archive");
        assert_eq!(roles["Drafts"], "drafts");
        assert_eq!(roles["Sent"], "sent");
        assert_eq!(roles["Trash"], "trash");
        assert_eq!(roles["Junk"], "junk");
    }

    #[tokio::test]
    async fn get_returns_only_requested_properties_and_always_the_id() {
        let (ctx, _d) = test_ctx();
        let res = ok(get(&ctx, json!({"ids": ["mbx_inbox"], "properties": ["name", "totalEmails"]})).await);
        let mailbox = res["list"][0].as_object().unwrap();
        let mut keys: Vec<&str> = mailbox.keys().map(|k| k.as_str()).collect();
        keys.sort();
        assert_eq!(keys, ["id", "name", "totalEmails"]);
    }

    #[tokio::test]
    async fn get_refuses_unknown_properties_and_malformed_ids() {
        let (ctx, _d) = test_ctx();
        assert_eq!(
            err_kind(get(&ctx, json!({"properties": ["name", "colour"]})).await),
            "invalidArguments"
        );
        assert_eq!(err_kind(get(&ctx, json!({"ids": "mbx_inbox"})).await), "invalidArguments");
        assert_eq!(err_kind(get(&ctx, json!({"ids": [7]})).await), "invalidArguments");
        let res = ok(get(&ctx, json!({"ids": null})).await);
        assert_eq!(res["list"].as_array().unwrap().len(), 6);
    }

    #[tokio::test]
    async fn get_counts_threads_and_leaves_drafts_out_of_the_unread_counts() {
        let (ctx, _d) = test_ctx();
        add_msg(&ctx, "m1", "inbox", false);
        add_msg(&ctx, "m2", "inbox", true);
        add_msg(&ctx, "m3", "sent", true);
        add_msg(&ctx, "m4", "inbox", true);
        add_msg(&ctx, "d1", "drafts", false);
        ctx.db.set_message_flags_by_id("d1", 16).unwrap();
        for id in ["m1", "m2", "m3"] {
            set_thread(&ctx, id, "thread-a");
        }
        let res = ok(get(&ctx, json!({})).await);
        let find = |id: &str| res["list"].as_array().unwrap().iter().find(|m| m["id"] == json!(id)).unwrap().clone();
        let inbox = find("mbx_inbox");
        assert_eq!(inbox["totalEmails"], json!(3));
        assert_eq!(inbox["unreadEmails"], json!(1));
        assert_eq!(inbox["totalThreads"], json!(2));
        assert_eq!(inbox["unreadThreads"], json!(1));
        let sent = find("mbx_sent");
        assert_eq!(sent["totalEmails"], json!(1));
        assert_eq!(sent["unreadEmails"], json!(0));
        assert_eq!(sent["totalThreads"], json!(1));
        assert_eq!(sent["unreadThreads"], json!(1));
        let drafts = find("mbx_drafts");
        assert_eq!(drafts["totalEmails"], json!(1));
        assert_eq!(drafts["unreadEmails"], json!(0));
        assert_eq!(drafts["unreadThreads"], json!(0));
    }

    async fn query_ids(ctx: &Arc<JmapContext>, args: Value) -> Vec<String> {
        ok(query(ctx, args).await)["ids"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap().to_string())
            .collect()
    }

    #[tokio::test]
    async fn query_filters_by_role_name_parent_and_subscription() {
        let (ctx, _d) = test_ctx();
        let projects = add_custom(&ctx, "tok_p", "Projects", None);
        let q3 = add_custom(&ctx, "tok_c", "Q3 plans", Some("tok_p"));
        assert_eq!(query_ids(&ctx, json!({"filter": {"role": "junk"}})).await, ["mbx_spam"]);
        assert_eq!(query_ids(&ctx, json!({"filter": {"hasAnyRole": false}})).await.len(), 2);
        assert_eq!(query_ids(&ctx, json!({"filter": {"role": null}})).await.len(), 2);
        assert_eq!(query_ids(&ctx, json!({"filter": {"hasAnyRole": true}})).await.len(), 6);
        assert_eq!(query_ids(&ctx, json!({"filter": {"name": "PLANS"}})).await, std::slice::from_ref(&q3));
        assert_eq!(query_ids(&ctx, json!({"filter": {"parentId": projects.clone()}})).await, std::slice::from_ref(&q3));
        let top = query_ids(&ctx, json!({"filter": {"parentId": null}})).await;
        assert_eq!(top.len(), 7);
        assert!(!top.contains(&q3));
        assert_eq!(query_ids(&ctx, json!({"filter": {"isSubscribed": false}})).await.len(), 0);
        let combined = json!({"filter": {"operator": "OR", "conditions": [{"role": "trash"}, {"name": "projects"}]}});
        assert_eq!(query_ids(&ctx, combined).await.len(), 2);
        let negated = json!({"filter": {"operator": "NOT", "conditions": [{"hasAnyRole": true}]}});
        assert_eq!(query_ids(&ctx, negated).await.len(), 2);
    }

    #[tokio::test]
    async fn query_refuses_filters_and_sorts_it_cannot_honour() {
        let (ctx, _d) = test_ctx();
        assert_eq!(err_kind(query(&ctx, json!({"filter": {"totalEmails": 3}})).await), "unsupportedFilter");
        assert_eq!(
            err_kind(query(&ctx, json!({"filter": {"operator": "AND", "conditions": [{"colour": "red"}]}})).await),
            "unsupportedFilter"
        );
        assert_eq!(err_kind(query(&ctx, json!({"filter": {"hasAnyRole": "yes"}})).await), "invalidArguments");
        assert_eq!(err_kind(query(&ctx, json!({"filter": {"operator": "XOR", "conditions": []}})).await), "invalidArguments");
        assert_eq!(
            err_kind(query(&ctx, json!({"sort": [{"property": "totalEmails"}]})).await),
            "unsupportedSort"
        );
        assert_eq!(
            err_kind(query(&ctx, json!({"sort": [{"property": "name", "collation": "i;octet"}]})).await),
            "unsupportedSort"
        );
        assert_eq!(err_kind(query(&ctx, json!({"limit": -1})).await), "invalidArguments");
        assert_eq!(err_kind(query(&ctx, json!({"anchor": "ghost"})).await), "anchorNotFound");
    }

    #[tokio::test]
    async fn query_sorts_pages_and_counts() {
        let (ctx, _d) = test_ctx();
        let by_name = json!([{"property": "name", "isAscending": true}]);
        let names = query_ids(&ctx, json!({"sort": by_name})).await;
        assert_eq!(names[0], "mbx_archive");
        assert_eq!(names[5], "mbx_trash");
        let desc = query_ids(&ctx, json!({"sort": [{"property": "name", "isAscending": false}]})).await;
        assert_eq!(desc[0], "mbx_trash");
        let by_order = query_ids(&ctx, json!({"sort": [{"property": "sortOrder"}]})).await;
        assert_eq!(by_order[0], "mbx_inbox");
        assert_eq!(by_order[5], "mbx_spam");
        let res = ok(query(&ctx, json!({"position": 2, "limit": 2, "calculateTotal": true})).await);
        assert_eq!(res["position"], json!(2));
        assert_eq!(res["ids"].as_array().unwrap().len(), 2);
        assert_eq!(res["total"], json!(6));
        let tail = ok(query(&ctx, json!({"position": -2})).await);
        assert_eq!(tail["position"], json!(4));
        assert_eq!(tail["ids"].as_array().unwrap().len(), 2);
        let anchored = query_ids(&ctx, json!({"anchor": "mbx_drafts", "anchorOffset": 1, "limit": 1})).await;
        assert_eq!(anchored, ["mbx_sent"]);
    }

    #[tokio::test]
    async fn query_honours_stored_sort_orders() {
        let (ctx, _d) = test_ctx();
        let mut created_ids = HashMap::new();
        ok(set(&ctx, json!({"update": {"mbx_trash": {"sortOrder": 0}}}), &mut created_ids).await);
        let ids = query_ids(&ctx, json!({"sort": [{"property": "sortOrder"}]})).await;
        assert_eq!(ids[0], "mbx_trash");
    }

    #[tokio::test]
    async fn query_sorts_and_filters_as_a_tree() {
        let (ctx, _d) = test_ctx();
        let a = add_custom(&ctx, "tok_a", "Alpha", None);
        let a1 = add_custom(&ctx, "tok_a1", "Beta", Some("tok_a"));
        let z = add_custom(&ctx, "tok_z", "Zulu", None);
        let ids = query_ids(&ctx, json!({"sortAsTree": true, "sort": [{"property": "name"}]})).await;
        let pos = |id: &str| ids.iter().position(|i| i == id).unwrap();
        assert_eq!(pos(&a1), pos(&a) + 1);
        assert!(pos(&z) > pos(&a1));
        let flat = json!({"filter": {"name": "beta"}});
        assert_eq!(query_ids(&ctx, flat).await, std::slice::from_ref(&a1));
        let tree = json!({"filter": {"name": "beta"}, "filterAsTree": true});
        assert!(query_ids(&ctx, tree).await.is_empty());
        let both = json!({"filter": {"operator": "OR", "conditions": [{"name": "alpha"}, {"name": "beta"}]}, "filterAsTree": true, "sortAsTree": true});
        assert_eq!(query_ids(&ctx, both).await, [a, a1]);
    }

    #[tokio::test]
    async fn changes_lists_mailboxes_whose_counts_moved() {
        let (ctx, _d) = test_ctx();
        let first = ctx.db.jmap_state_bump("Mailbox").unwrap();
        add_msg(&ctx, "m1", "inbox", false);
        let second = ctx.db.jmap_state_bump("Mailbox").unwrap();
        let res = ok(changes(&ctx, json!({"sinceState": first.to_string()})).await);
        assert_eq!(res["updated"], json!(["mbx_inbox"]));
        assert_eq!(res["created"], json!([]));
        assert_eq!(res["newState"], json!(second.to_string()));
        ctx.db.jmap_state_bump("Mailbox").unwrap();
        let quiet = ok(changes(&ctx, json!({"sinceState": second.to_string()})).await);
        assert_eq!(quiet["updated"], json!([]));
        ctx.db.set_message_flags_by_id("m1", 1).unwrap();
        let third = ctx.db.jmap_state_bump("Mailbox").unwrap();
        let read = ok(changes(&ctx, json!({"sinceState": (third - 1).to_string()})).await);
        assert_eq!(read["updated"], json!(["mbx_inbox"]));
    }

    #[tokio::test]
    async fn changes_validates_its_arguments() {
        let (ctx, _d) = test_ctx();
        let current = ctx.db.jmap_state_bump("Mailbox").unwrap();
        for bad in [json!(0), json!(-1), json!("1.5")] {
            assert_eq!(
                err_kind(changes(&ctx, json!({"sinceState": "0", "maxChanges": bad})).await),
                "invalidArguments"
            );
        }
        assert_eq!(
            err_kind(changes(&ctx, json!({"sinceState": (current + 5).to_string()})).await),
            "cannotCalculateChanges"
        );
        assert_eq!(
            err_kind(changes(&ctx, json!({"sinceState": "not-a-state"})).await),
            "cannotCalculateChanges"
        );
    }

    #[tokio::test]
    async fn changes_never_returns_more_than_max_changes() {
        let (ctx, _d) = test_ctx();
        ctx.db.jmap_record_sync_batch("Mailbox", &["a", "b"]).unwrap();
        assert_eq!(
            err_kind(changes(&ctx, json!({"sinceState": "0", "maxChanges": 1})).await),
            "cannotCalculateChanges"
        );
    }

    #[tokio::test]
    async fn changes_honours_max_changes_without_splitting_a_state() {
        let (ctx, _d) = test_ctx();
        ctx.db.jmap_record_sync_batch("Mailbox", &["a", "b"]).unwrap();
        ctx.db.jmap_record_updated_batch("Mailbox", &["c"]).unwrap();
        let first = ok(changes(&ctx, json!({"sinceState": "0", "maxChanges": 2})).await);
        assert_eq!(first["hasMoreChanges"], json!(true));
        assert_eq!(first["created"].as_array().unwrap().len(), 2);
        assert_eq!(first["newState"], json!("1"));
        let rest = ok(changes(&ctx, json!({"sinceState": "1", "maxChanges": 2})).await);
        assert_eq!(rest["hasMoreChanges"], json!(false));
        assert_eq!(rest["updated"], json!(["c"]));
        assert_eq!(rest["newState"], json!("2"));
    }

    #[tokio::test]
    async fn set_stores_sort_order_and_subscription_and_reports_the_change() {
        let (ctx, _d) = test_ctx();
        let before = ctx.db.jmap_state_get("Mailbox").unwrap();
        let mut created_ids = HashMap::new();
        let res = ok(set(
            &ctx,
            json!({"update": {"mbx_inbox": {"sortOrder": 9, "isSubscribed": false}}}),
            &mut created_ids,
        )
        .await);
        assert!(res["updated"].as_object().unwrap().contains_key("mbx_inbox"));
        assert_ne!(res["newState"], json!(before.to_string()));
        let got = ok(get(&ctx, json!({"ids": ["mbx_inbox"]})).await);
        assert_eq!(got["list"][0]["sortOrder"], json!(9));
        assert_eq!(got["list"][0]["isSubscribed"], json!(false));
        let delta = ok(changes(&ctx, json!({"sinceState": before.to_string()})).await);
        assert_eq!(delta["updated"], json!(["mbx_inbox"]));
        assert_eq!(query_ids(&ctx, json!({"filter": {"isSubscribed": false}})).await, ["mbx_inbox"]);

        let same = ok(set(&ctx, json!({"update": {"mbx_inbox": {"sortOrder": 9}}}), &mut created_ids).await);
        assert_eq!(same["newState"], res["newState"]);
    }

    #[tokio::test]
    async fn set_rejects_bad_sort_orders_subscriptions_and_role_changes() {
        let (ctx, _d) = test_ctx();
        let mut created_ids = HashMap::new();
        let res = ok(set(
            &ctx,
            json!({"update": {
                "mbx_inbox": {"sortOrder": -1},
                "mbx_sent": {"sortOrder": 2147483648u64},
                "mbx_trash": {"sortOrder": "high"},
                "mbx_spam": {"isSubscribed": "yes"},
                "mbx_drafts": {"role": null},
                "mbx_archive": {"role": "trash"}
            }}),
            &mut created_ids,
        )
        .await);
        for (id, property) in [
            ("mbx_inbox", "sortOrder"),
            ("mbx_sent", "sortOrder"),
            ("mbx_trash", "sortOrder"),
            ("mbx_spam", "isSubscribed"),
            ("mbx_drafts", "role"),
            ("mbx_archive", "role"),
        ] {
            assert_eq!(res["notUpdated"][id]["type"], json!("invalidProperties"), "{}", id);
            assert_eq!(res["notUpdated"][id]["properties"], json!([property]), "{}", id);
        }
        let again = ok(set(
            &ctx,
            json!({"update": {"mbx_inbox": {"role": "inbox"}}}),
            &mut created_ids,
        )
        .await);
        assert!(again["updated"].as_object().unwrap().contains_key("mbx_inbox"));
    }

    #[tokio::test]
    async fn set_validates_argument_shapes() {
        let (ctx, _d) = test_ctx();
        let mut created_ids = HashMap::new();
        for args in [
            json!({"create": []}),
            json!({"update": "x"}),
            json!({"destroy": "mbx_trash"}),
            json!({"destroy": [3]}),
            json!({"ifInState": 4}),
            json!({"onDestroyRemoveEmails": "yes"}),
        ] {
            assert_eq!(err_kind(set(&ctx, args, &mut created_ids).await), "invalidArguments");
        }
    }

    #[test]
    fn creation_order_puts_parents_first() {
        let creates = json!({
            "a": {"name": "Child", "parentId": "#b"},
            "b": {"name": "Parent", "parentId": "#c"},
            "c": {"name": "Root"},
            "d": {"name": "Loose", "parentId": "#missing"}
        });
        let order: Vec<&String> = creation_order(creates.as_object().unwrap());
        let pos = |k: &str| order.iter().position(|x| x.as_str() == k).unwrap();
        assert_eq!(order.len(), 4);
        assert!(pos("c") < pos("b") && pos("b") < pos("a"));
    }

    #[test]
    fn created_mailbox_reports_the_server_set_properties() {
        let dir = tempfile::tempdir().unwrap();
        let db = Database::open_with_key(dir.path(), &[5u8; 32]).unwrap();
        db.upsert_custom_folder(&crate::db::CustomFolder {
            label_token: "tok_n".to_string(),
            server_id: "srv-n".to_string(),
            name: "Notes".to_string(),
            parent_token: None,
            sort_order: 0,
            created_at: None,
        })
        .unwrap();
        let id = crate::folders::jmap_mailbox_id("tok_n");
        let out = created_mailbox(&db, &id, "  Notes ");
        assert_eq!(out["id"], json!(id));
        assert_eq!(out["name"], json!("Notes"));
        assert_eq!(out["sortOrder"], json!(100));
        assert_eq!(out["role"], Value::Null);
        assert_eq!(out["isSubscribed"], json!(true));
        assert_eq!(out["totalThreads"], json!(0));
        assert!(out.get("parentId").is_none());
        assert!(created_mailbox(&db, &id, "Notes").get("name").is_none());
    }

    async fn folder_backend(
        ids: &[&str],
        page: usize,
        stalled: bool,
    ) -> (String, Arc<tokio::sync::Mutex<Vec<String>>>) {
        let calls = Arc::new(tokio::sync::Mutex::new(Vec::new()));
        let held = Arc::new(tokio::sync::Mutex::new(
            ids.iter().map(|id| id.to_string()).collect::<Vec<String>>(),
        ));
        let seen = calls.clone();
        let app = axum::Router::new().fallback(move |req: axum::http::Request<axum::body::Body>| {
            let seen = seen.clone();
            let held = held.clone();
            async move {
                let path = req.uri().path().to_string();
                seen.lock().await.push(format!("{} {}", req.method(), path));
                let mut held = held.lock().await;
                if let Some(id) = path.strip_prefix("/mail/v1/messages/") {
                    held.retain(|h| h != id);
                }
                let offset = req
                    .uri()
                    .query()
                    .unwrap_or("")
                    .split('&')
                    .find_map(|pair| pair.strip_prefix("offset="))
                    .and_then(|v| v.parse::<usize>().ok())
                    .unwrap_or(0);
                let items: Vec<Value> = held
                    .iter()
                    .skip(offset)
                    .take(page)
                    .map(|id| {
                        json!({
                            "id": id,
                            "item_type": "received",
                            "encrypted_envelope": "",
                            "envelope_nonce": "",
                            "folder_token": "",
                            "is_external": false,
                            "created_at": "2026-01-01T00:00:00Z",
                        })
                    })
                    .collect();
                let has_more = stalled || offset + items.len() < held.len();
                axum::Json(json!({"items": items, "total": held.len(), "has_more": has_more}))
            }
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        (format!("http://127.0.0.1:{}", port), calls)
    }

    fn with_backend(ctx: &Arc<JmapContext>, base: &str) -> Arc<JmapContext> {
        JmapContext::new(
            ctx.session.clone(),
            ctx.db.clone(),
            Arc::new(crate::api_client::ApiClient::new_with_base_url(base)),
            ctx.broadcaster.clone(),
        )
    }

    #[tokio::test]
    async fn set_destroy_with_remove_emails_covers_messages_not_yet_synced() {
        let (ctx, _d) = test_ctx();
        let (base, calls) = folder_backend(&["x1", "x2", "x3"], 1, false).await;
        let ctx = with_backend(&ctx, &base);
        let id = add_custom(&ctx, "tok_x", "Scratch", None);
        add_msg(&ctx, "x1", "folder:tok_x", false);
        let args = json!({"destroy": [id.clone()], "onDestroyRemoveEmails": true});
        let res = ok(set(&ctx, args, &mut HashMap::new()).await);
        assert_eq!(res["destroyed"], json!([id]));
        let calls = calls.lock().await.clone();
        for message_id in ["x1", "x2", "x3"] {
            assert!(calls.contains(&format!("DELETE /mail/v1/messages/{}", message_id)), "{:?}", calls);
        }
        assert!(ctx.db.list_custom_folders().unwrap().is_empty());
    }

    #[tokio::test]
    async fn set_destroy_with_remove_emails_keeps_the_folder_when_the_listing_is_incomplete() {
        let (ctx, _d) = test_ctx();
        let (base, calls) = folder_backend(&["x1"], 10, true).await;
        let ctx = with_backend(&ctx, &base);
        let id = add_custom(&ctx, "tok_x", "Scratch", None);
        let args = json!({"destroy": [id.clone()], "onDestroyRemoveEmails": true});
        let res = ok(set(&ctx, args, &mut HashMap::new()).await);
        assert_eq!(res["notDestroyed"][&id]["type"], json!("serverFail"));
        assert!(calls.lock().await.iter().all(|call| call.starts_with("GET ")));
        assert_eq!(ctx.db.list_custom_folders().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn set_destroy_reports_a_failed_message_count() {
        for remove_emails in [true, false] {
            let (ctx, _d) = test_ctx();
            let (base, _calls) = folder_backend(&[], 10, false).await;
            let ctx = with_backend(&ctx, &base);
            let id = add_custom(&ctx, "tok_x", "Scratch", None);
            ctx.db.with_conn(|conn| conn.execute_batch("DROP TABLE message_cache;")).unwrap();
            let args = json!({"destroy": [id.clone()], "onDestroyRemoveEmails": remove_emails});
            let res = ok(set(&ctx, args, &mut HashMap::new()).await);
            assert_eq!(res["notDestroyed"][&id]["type"], json!("serverFail"));
            assert_eq!(ctx.db.list_custom_folders().unwrap().len(), 1);
        }
    }

    #[tokio::test]
    async fn set_destroy_with_remove_emails_destroys_the_messages_it_held() {
        let (ctx, _d) = test_ctx();
        let (base, calls) = folder_backend(&["x1", "x2"], 100, false).await;
        let ctx = JmapContext::new(
            ctx.session.clone(),
            ctx.db.clone(),
            Arc::new(crate::api_client::ApiClient::new_with_base_url(&base)),
            ctx.broadcaster.clone(),
        );
        let id = add_custom(&ctx, "tok_x", "Scratch", None);
        add_msg(&ctx, "x1", "folder:tok_x", false);
        add_msg(&ctx, "x2", "folder:tok_x", true);
        add_msg(&ctx, "keep", "inbox", false);
        let email_before = ctx.db.jmap_state_get("Email").unwrap();
        let mut created_ids = HashMap::new();
        let res = ok(set(
            &ctx,
            json!({"destroy": [id.clone()], "onDestroyRemoveEmails": true}),
            &mut created_ids,
        )
        .await);
        assert_eq!(res["destroyed"], json!([id]));
        assert!(ctx.db.get_cached_message("x1").unwrap().is_none());
        assert!(ctx.db.get_cached_message("x2").unwrap().is_none());
        assert!(ctx.db.get_cached_message("keep").unwrap().is_some());
        let calls = calls.lock().await.clone();
        assert!(calls.contains(&"DELETE /mail/v1/messages/x1".to_string()));
        assert!(calls.contains(&"DELETE /mail/v1/messages/x2".to_string()));
        assert_ne!(ctx.db.jmap_state_get("Email").unwrap(), email_before);
        let (entries, _, _, _) = ctx.db.jmap_changes_since("Email", email_before).unwrap();
        assert!(entries.contains(&("x1".to_string(), "destroyed".to_string())));
    }

    #[tokio::test]
    async fn set_destroy_with_remove_emails_keeps_the_folder_when_the_server_refuses() {
        let (ctx, _d) = test_ctx();
        let id = add_custom(&ctx, "tok_y", "Scratch", None);
        add_msg(&ctx, "y1", "folder:tok_y", false);
        let app = axum::Router::new().fallback(|| async { axum::http::StatusCode::INTERNAL_SERVER_ERROR });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        let ctx = JmapContext::new(
            ctx.session.clone(),
            ctx.db.clone(),
            Arc::new(crate::api_client::ApiClient::new_with_base_url(&format!("http://127.0.0.1:{}", port))),
            ctx.broadcaster.clone(),
        );
        let mut created_ids = HashMap::new();
        let res = ok(set(
            &ctx,
            json!({"destroy": [id.clone()], "onDestroyRemoveEmails": true}),
            &mut created_ids,
        )
        .await);
        assert_eq!(res["notDestroyed"][&id]["type"], json!("serverFail"));
        assert!(ctx.db.get_cached_message("y1").unwrap().is_some());
        assert_eq!(ctx.db.list_custom_folders().unwrap().len(), 1);
    }

    #[test]
    fn partition_ops_create_then_update_stays_created() {
        let entries = vec![
            ("a".to_string(), "created".to_string()),
            ("a".to_string(), "updated".to_string()),
        ];
        let (created, updated, destroyed) = partition_ops(entries);
        assert_eq!(created, vec!["a".to_string()]);
        assert!(updated.is_empty());
        assert!(destroyed.is_empty());
    }

    #[test]
    fn partition_ops_destroy_wins() {
        let entries = vec![
            ("b".to_string(), "created".to_string()),
            ("b".to_string(), "destroyed".to_string()),
        ];
        let (created, updated, destroyed) = partition_ops(entries);
        assert!(created.is_empty());
        assert!(updated.is_empty());
        assert_eq!(destroyed, vec!["b".to_string()]);
    }

    #[test]
    fn partition_ops_destroyed_then_recreated_ignores_later() {
        let entries = vec![
            ("c".to_string(), "destroyed".to_string()),
            ("c".to_string(), "created".to_string()),
        ];
        let (created, _updated, destroyed) = partition_ops(entries);
        assert!(created.is_empty());
        assert_eq!(destroyed, vec!["c".to_string()]);
    }

    #[test]
    fn partition_ops_empty() {
        let (created, updated, destroyed) = partition_ops(Vec::new());
        assert!(created.is_empty() && updated.is_empty() && destroyed.is_empty());
    }
}
