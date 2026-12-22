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
use std::collections::{HashMap, HashSet};

use rusqlite::{params, params_from_iter, Connection};
use sha2::{Digest, Sha256};

use super::text::is_invisible;
use crate::db::Database;
use crate::folders::LABEL_PREFIX;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Target {
    Folder(String),
    Label(String),
    Sender(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Block {
    pub id: i64,
    pub target: Target,
    pub app_id: Option<String>,
}

#[derive(Debug, Default)]
pub struct BlockSet {
    folders: HashSet<String>,
    labels: HashSet<String>,
    addresses: HashSet<String>,
    domains: HashSet<String>,
    codes: bool,
}

const HIDES_CODES: &str = "hides_codes";
const CHUNK: usize = 500;
const NEAR_CHARS: usize = 60;
const CODE_WORDS: &[&str] = &["code", "codes", "pin", "pins", "otp", "otps", "passcode", "passcodes"];
const CODE_PHRASES: &[&str] = &[
    "verification code",
    "one-time password",
    "one time password",
    "one-time code",
    "one time code",
    "one-time passcode",
    "security code",
    "login code",
    "log-in code",
    "sign-in code",
    "sign in code",
    "authentication code",
    "confirmation code",
    "access code",
    "backup code",
    "recovery code",
    "reset your password",
    "password reset",
    "reset password",
    "magic link",
    "sign-in link",
    "login link",
    "bestätigungscode",
    "sicherheitscode",
    "passwort zurücksetzen",
    "code de vérification",
    "code de sécurité",
    "réinitialiser votre mot de passe",
    "código de verificación",
    "restablecer tu contraseña",
    "codice di verifica",
    "验证码",
    "驗證碼",
    "認証コード",
    "確認コード",
];

const LONGEST_DOMAIN: usize = 253;
const LONGEST_WRITTEN_DOMAIN: usize = 1024;

struct Address {
    local: String,
    domain: Option<String>,
}

fn seen_text(text: &str) -> String {
    text.chars()
        .filter(|ch| !is_invisible(*ch))
        .flat_map(char::to_lowercase)
        .collect()
}

fn ascii_domain(domain: &str) -> Option<String> {
    if domain.len() > LONGEST_WRITTEN_DOMAIN {
        return None;
    }
    let ascii = idna::domain_to_ascii(domain).unwrap_or_else(|_| domain.to_lowercase());
    let ascii = ascii.trim_end_matches('.');
    (ascii.len() <= LONGEST_DOMAIN).then(|| ascii.to_string())
}

fn ends_address(ch: char) -> bool {
    ch.is_whitespace()
        || ch.is_control()
        || matches!(
            ch,
            '<' | '>' | ',' | ';' | ':' | '"' | '(' | ')' | '[' | ']' | '@'
        )
}

fn is_quote_mark(ch: char) -> bool {
    matches!(ch, '\u{ab}' | '\u{bb}' | '\u{2018}'..='\u{201f}' | '\u{2039}' | '\u{203a}')
}

fn ends_domain(ch: char) -> bool {
    ends_address(ch)
        || is_quote_mark(ch)
        || matches!(ch, '\u{3008}'..='\u{301f}')
        || ch.is_ascii() && !ch.is_ascii_alphanumeric() && !matches!(ch, '-' | '.' | '_')
}

fn wraps_address(ch: char) -> bool {
    is_quote_mark(ch) || matches!(ch, '\'' | '*' | '|' | '=' | '/' | '_' | '{' | '}' | '`' | '~')
}

fn readings_of(local: String) -> Vec<String> {
    let bare = local.trim_matches(wraps_address).to_string();
    let value = local.rsplit(['=', '|', '/']).next().unwrap_or_default();
    let value = value.trim_matches(wraps_address).to_string();
    let mut readings = vec![local];
    for reading in [bare, value] {
        if !reading.is_empty() && !readings.contains(&reading) {
            readings.push(reading);
        }
    }
    readings
}

fn local_before(text: &str) -> String {
    if let Some(quoted) = text.strip_suffix('"') {
        return quoted.rsplit('"').next().unwrap_or_default().to_string();
    }
    let start = text.rfind(ends_address).map_or(0, |at| {
        at + text[at..].chars().next().map_or(0, char::len_utf8)
    });
    text[start..].to_string()
}

fn addresses_in(text: &str) -> Vec<Address> {
    let text = seen_text(text);
    text.match_indices('@')
        .flat_map(|(at, _)| {
            let after = &text[at + 1..];
            let end = after.find(ends_domain).unwrap_or(after.len());
            let domain = ascii_domain(after[..end].trim_end_matches(['_', '-']));
            let locals = match domain.as_deref() {
                Some("") => Vec::new(),
                _ => readings_of(local_before(&text[..at])),
            };
            locals.into_iter().map(move |local| Address { local, domain: domain.clone() })
        })
        .collect()
}

pub(super) fn sender_value(raw: &str) -> Option<String> {
    let text = seen_text(raw.trim());
    let (local, domain) = match text.rsplit_once('@') {
        Some(("", domain)) => (None, domain),
        Some((local, domain)) => (Some(local), domain),
        None => (None, text.as_str()),
    };
    if local.is_some_and(|local| local.contains(ends_address)) {
        return None;
    }
    let domain = ascii_domain(domain)?;
    let labels: Vec<&str> = domain.split('.').collect();
    let is_label = |label: &&str| {
        !label.is_empty()
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    };
    if labels.len() < 2 || !labels.iter().all(is_label) {
        return None;
    }
    Some(match local {
        Some(local) => format!("{local}@{domain}"),
        None => domain,
    })
}

fn stored_form(target: &Target) -> Result<(&'static str, String), String> {
    let (kind, value) = match target {
        Target::Folder(value) => ("folder", Some(value.trim().to_string())),
        Target::Label(value) => ("label", Some(value.trim().to_string())),
        Target::Sender(value) => ("sender", sender_value(value)),
    };
    match value.filter(|value| !value.is_empty()) {
        Some(value) => Ok((kind, value)),
        None => Err(format!("not a valid {kind}")),
    }
}

fn block_of(row: &rusqlite::Row<'_>) -> rusqlite::Result<Block> {
    let value: String = row.get(2)?;
    let target = match row.get::<_, String>(1)?.as_str() {
        "folder" => Target::Folder(value),
        "label" => Target::Label(value),
        _ => Target::Sender(value),
    };
    let app_id: String = row.get(3)?;
    Ok(Block {
        id: row.get(0)?,
        target,
        app_id: (!app_id.is_empty()).then_some(app_id),
    })
}

pub fn add(
    db: &Database,
    target: &Target,
    app_id: Option<&str>,
    now: i64,
) -> Result<Block, String> {
    let (kind, value) = stored_form(target)?;
    let owner = app_id.unwrap_or_default();
    db.with_conn(|conn| {
        if app_id.is_some() && !conn.prepare("SELECT 1 FROM mcp_app WHERE id = ?1")?.exists([owner])? {
            return Ok(None);
        }
        conn.execute(
            "INSERT INTO mcp_block (kind, value, app_id, created_at) VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(kind, value, app_id) DO NOTHING",
            params![kind, value, owner, now],
        )?;
        conn.query_row(
            "SELECT id, kind, value, app_id FROM mcp_block WHERE kind = ?1 AND value = ?2 AND app_id = ?3",
            params![kind, value, owner],
            block_of,
        )
        .map(Some)
    })?
    .ok_or_else(|| "unknown app".to_string())
}

pub fn remove(db: &Database, id: i64) -> Result<bool, String> {
    db.with_conn(|conn| Ok(conn.execute("DELETE FROM mcp_block WHERE id = ?1", [id])? > 0))
}

pub fn list(db: &Database) -> Result<Vec<Block>, String> {
    db.with_conn(|conn| {
        conn.prepare("SELECT id, kind, value, app_id FROM mcp_block ORDER BY id")?
            .query_map([], block_of)?
            .collect()
    })
}

fn codes_hidden(conn: &Connection) -> rusqlite::Result<bool> {
    Ok(super::setting(conn, HIDES_CODES)?.is_some_and(|value| value != "0"))
}

pub fn hides_codes(db: &Database) -> Result<bool, String> {
    db.with_conn(codes_hidden)
}

pub fn set_hides_codes(db: &Database, on: bool) -> Result<(), String> {
    db.with_conn(|conn| super::save_setting(conn, HIDES_CODES, if on { "1" } else { "0" }))
}

fn without_tags(text: &str, gap: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(open) = rest.find('<') {
        let Some(close) = rest[open..].find('>') else {
            break;
        };
        out.push_str(&rest[..open]);
        out.push_str(gap);
        rest = &rest[open + close + 1..];
    }
    out.push_str(rest);
    out
}

fn number_starts(chars: &[char]) -> Vec<usize> {
    let mut starts = Vec::new();
    let mut at = 0;
    while at < chars.len() {
        if !chars[at].is_ascii_digit() || (at > 0 && chars[at - 1].is_alphanumeric()) {
            at += 1;
            continue;
        }
        let start = at;
        let (mut total, mut run, mut has_code_run) = (0, 0, false);
        while at < chars.len() {
            if chars[at].is_ascii_digit() {
                run += 1;
                total += 1;
            } else if matches!(chars[at], '-' | ' ')
                && chars.get(at + 1).is_some_and(char::is_ascii_digit)
            {
                has_code_run |= (4..=8).contains(&run);
                run = 0;
            } else {
                break;
            }
            at += 1;
        }
        let is_split = run < total;
        has_code_run |= (4..=8).contains(&run);
        let ends_cleanly = chars.get(at).is_none_or(|ch| !ch.is_alphanumeric());
        if ends_cleanly && (has_code_run || (is_split && total >= 4)) {
            starts.push(start);
        }
    }
    starts
}

fn mixed_starts(chars: &[char]) -> Vec<usize> {
    let mut starts = Vec::new();
    let mut at = 0;
    while at < chars.len() {
        let start = at;
        let (mut total, mut switches, mut before) = (0, 0, None);
        while at < chars.len() {
            let ch = chars[at];
            if ch.is_alphanumeric() {
                let is_digit = ch.is_ascii_digit();
                switches += usize::from(before.is_some_and(|before| before != is_digit));
                before = Some(is_digit);
                total += 1;
            } else if ch != '-' || at == start || !chars.get(at + 1).is_some_and(|next| next.is_alphanumeric()) {
                break;
            }
            at += 1;
        }
        if (4..=10).contains(&total) && switches >= 2 {
            starts.push(start);
        }
        at = at.max(start + 1);
    }
    starts
}

fn word_starts(chars: &[char]) -> Vec<usize> {
    let mut starts = Vec::new();
    let mut at = 0;
    while at < chars.len() {
        let start = at;
        while at < chars.len() && chars[at].is_alphanumeric() {
            at += 1;
        }
        if CODE_WORDS
            .iter()
            .any(|word| word.chars().eq(chars[start..at].iter().copied()))
        {
            starts.push(start);
        }
        at = at.max(start + 1);
    }
    starts
}

fn holds_code(text: &str) -> bool {
    let text = text.split_whitespace().collect::<Vec<_>>().join(" ");
    if CODE_PHRASES.iter().any(|phrase| text.contains(phrase)) {
        return true;
    }
    let chars: Vec<char> = text.chars().collect();
    let words = word_starts(&chars);
    if words.is_empty() {
        return false;
    }
    number_starts(&chars).into_iter().chain(mixed_starts(&chars)).any(|number| {
        let next = words.partition_point(|word| word + NEAR_CHARS < number);
        words
            .get(next)
            .is_some_and(|word| *word <= number + NEAR_CHARS)
    })
}

pub fn looks_like_code(subject: &str, body: &str) -> bool {
    let raw = format!("{subject}\n{body}");
    let text = seen_text(&raw);
    holds_code(&text)
        || (raw.contains('&') && holds_code(&without_tags(&seen_text(&super::text::decode(&raw)), "")))
        || (text.contains('<')
            && (holds_code(&without_tags(&text, "")) || holds_code(&without_tags(&text, " "))))
}

fn with_subfolders(
    conn: &Connection,
    blocked: HashSet<String>,
) -> rusqlite::Result<HashSet<String>> {
    if blocked.is_empty() {
        return Ok(blocked);
    }
    let pairs: Vec<(String, String)> = conn
        .prepare(
            "SELECT parent_token, label_token FROM custom_folder WHERE parent_token IS NOT NULL",
        )?
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?
        .collect::<rusqlite::Result<_>>()?;
    let mut children: HashMap<String, Vec<String>> = HashMap::new();
    for (parent, child) in pairs {
        children
            .entry(format!("{LABEL_PREFIX}{parent}"))
            .or_default()
            .push(format!("{LABEL_PREFIX}{child}"));
    }
    let mut waiting: Vec<String> = blocked.iter().cloned().collect();
    let mut all = blocked;
    while let Some(folder) = waiting.pop() {
        for child in children.get(&folder).into_iter().flatten() {
            if all.insert(child.clone()) {
                waiting.push(child.clone());
            }
        }
    }
    Ok(all)
}

impl BlockSet {
    pub fn load(db: &Database, app_id: &str) -> Result<Self, String> {
        db.with_conn(|conn| {
            let mut set = Self {
                codes: codes_hidden(conn)?,
                ..Self::default()
            };
            let blocks: Vec<Block> = conn
                .prepare("SELECT id, kind, value, app_id FROM mcp_block WHERE app_id IN ('', ?1)")?
                .query_map([app_id], block_of)?
                .collect::<rusqlite::Result<_>>()?;
            for block in blocks {
                match block.target {
                    Target::Folder(value) => set.folders.insert(value),
                    Target::Label(value) => set.labels.insert(value),
                    Target::Sender(value) if value.contains('@') => set.addresses.insert(value),
                    Target::Sender(value) => set.domains.insert(value),
                };
            }
            set.folders = with_subfolders(conn, std::mem::take(&mut set.folders))?;
            Ok(set)
        })
    }

    pub fn visible(&self, db: &Database, ids: &[String]) -> Result<Vec<String>, String> {
        let mut shown = Vec::with_capacity(ids.len());
        for chunk in ids.chunks(CHUNK) {
            let allowed = db.with_conn(|conn| self.allowed(conn, chunk))?;
            shown.extend(chunk.iter().filter(|id| allowed.contains(*id)).cloned());
        }
        Ok(shown)
    }

    fn allowed(&self, conn: &Connection, ids: &[String]) -> rusqlite::Result<HashSet<String>> {
        let marks = vec!["?"; ids.len()].join(",");
        let body = if self.codes { "body_text" } else { "NULL" };
        let mut allowed = HashSet::with_capacity(ids.len());
        let mut messages = conn.prepare(&format!(
            "SELECT aster_id, folder, sender, subject, {body} FROM message_cache WHERE aster_id IN ({marks})"
        ))?;
        let mut rows = messages.query(params_from_iter(ids))?;
        while let Some(row) = rows.next()? {
            let folder: String = row.get(1)?;
            let sender: Option<String> = row.get(2)?;
            let subject: Option<String> = row.get(3)?;
            let text: Option<String> = row.get(4)?;
            let hidden = self.hides_folder(&folder)
                || self.hides_sender(sender.as_deref().unwrap_or_default())
                || (self.codes
                    && looks_like_code(&subject.unwrap_or_default(), &text.unwrap_or_default()));
            if !hidden {
                allowed.insert(row.get(0)?);
            }
        }
        if !self.labels.is_empty() {
            let mut tags = conn.prepare(&format!(
                "SELECT aster_id, tag_token FROM message_tag WHERE aster_id IN ({marks})"
            ))?;
            let mut rows = tags.query(params_from_iter(ids))?;
            while let Some(row) = rows.next()? {
                if self.labels.contains(&row.get::<_, String>(1)?) {
                    allowed.remove(&row.get::<_, String>(0)?);
                }
            }
        }
        Ok(allowed)
    }

    pub fn hides_folder(&self, label: &str) -> bool {
        self.folders.contains(label)
    }

    pub(super) fn hides_label(&self, tag_token: &str) -> bool {
        self.labels.contains(tag_token)
    }

    pub(super) fn hides_codes(&self) -> bool {
        self.codes
    }

    pub(super) fn has_places(&self) -> bool {
        !self.folders.is_empty() || !self.labels.is_empty()
    }

    pub fn hides_address(&self, text: &str) -> bool {
        text.contains('@') && self.hides_sender(text)
    }

    pub(super) fn hides_any_sender(&self) -> bool {
        !self.addresses.is_empty() || !self.domains.is_empty()
    }

    pub(super) fn sender_fingerprint(&self) -> String {
        let sorted = |list: &HashSet<String>| {
            let mut sorted: Vec<String> = list.iter().cloned().collect();
            sorted.sort();
            sorted
        };
        let senders = serde_json::json!([sorted(&self.addresses), sorted(&self.domains)]);
        format!("{:x}", Sha256::digest(senders.to_string()))
    }

    pub(super) fn names_hidden(&self, text: &str) -> bool {
        text.contains('@')
            && addresses_in(text)
                .iter()
                .any(|address| self.hides_one(address))
    }

    fn hides_sender(&self, text: &str) -> bool {
        if !self.hides_any_sender() {
            return false;
        }
        let found = addresses_in(text);
        found.is_empty() || found.iter().any(|address| self.hides_one(address))
    }

    fn hides_one(&self, address: &Address) -> bool {
        let local = &address.local;
        let Some(domain) = &address.domain else {
            return self.hides_any_sender();
        };
        let suffixes = std::iter::successors(Some(domain.as_str()), |rest| {
            rest.split_once('.').map(|(_, tail)| tail)
        });
        if suffixes
            .into_iter()
            .any(|suffix| self.domains.contains(suffix))
        {
            return true;
        }
        if local.is_empty() {
            return self
                .addresses
                .iter()
                .any(|blocked| blocked.rsplit('@').next() == Some(domain.as_str()));
        }
        self.addresses.contains(&format!("{local}@{domain}"))
    }
}
