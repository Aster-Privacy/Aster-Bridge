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
use std::collections::BTreeSet;
use std::fmt::Write;

use rand_core::{OsRng, RngCore};
use rusqlite::{params, Connection, OptionalExtension, Transaction, TransactionBehavior};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use uuid::Uuid;
use zeroize::Zeroizing;

use super::policy::{Ability, Access, Mode};
use crate::auth::app_passwords::clean_label;
use crate::db::Database;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct App {
    pub id: String,
    pub name: String,
    pub access: Access,
    pub created_at: i64,
    pub last_used_at: Option<i64>,
}

pub struct NewApp {
    pub app: App,
    pub token: Zeroizing<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Entry {
    Ready(App),
    TurnedOff,
    Unknown,
}

const TOKEN_PREFIX: &str = "aster_mcp_";
const FALLBACK_NAME: &str = "AI app";
const TURNED_ON: &str = "turned_on";
const COLUMNS: &str = "id, name, mode, abilities, created_at, last_used_at";

struct Row {
    app: App,
    readable: bool,
}

fn random_hex() -> Zeroizing<String> {
    let mut bytes = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(&mut bytes[..]);
    let mut text = Zeroizing::new(String::with_capacity(64));
    for byte in bytes.iter() {
        let _ = write!(text, "{byte:02x}");
    }
    text
}

fn new_token() -> Zeroizing<String> {
    Zeroizing::new(format!("{TOKEN_PREFIX}{}", random_hex().as_str()))
}

fn hash_of(token: &str) -> String {
    format!("{:x}", Sha256::digest(token.as_bytes()))
}

fn codes_of(access: &Access) -> String {
    access
        .abilities
        .iter()
        .map(|ability| ability.code())
        .collect::<Vec<_>>()
        .join(",")
}

fn row_of(row: &rusqlite::Row<'_>) -> rusqlite::Result<Row> {
    let mode = Mode::from_code(&row.get::<_, String>(2)?);
    let abilities = match mode {
        Some(_) => row
            .get::<_, String>(3)?
            .split(',')
            .filter_map(Ability::from_code)
            .collect(),
        None => BTreeSet::new(),
    };
    let app = App {
        id: row.get(0)?,
        name: row.get(1)?,
        access: Access {
            mode: mode.unwrap_or(Mode::ReadOnly),
            abilities,
        },
        created_at: row.get(4)?,
        last_used_at: row.get(5)?,
    };
    Ok(Row {
        app,
        readable: mode.is_some(),
    })
}

fn free_name(conn: &Connection, wanted: &str) -> rusqlite::Result<String> {
    let mut name = wanted.to_string();
    let mut number = 2;
    while conn
        .prepare_cached("SELECT 1 FROM mcp_app WHERE name = ?1")?
        .exists([&name])?
    {
        name = format!("{wanted} {number}");
        number += 1;
    }
    Ok(name)
}

fn is_on(conn: &Connection) -> rusqlite::Result<bool> {
    Ok(super::setting(conn, TURNED_ON)?.is_none_or(|value| value == "1"))
}

pub fn connect(db: &Database, name: &str, mode: Mode, now: i64) -> Result<NewApp, String> {
    let wanted = clean_label(name, FALLBACK_NAME);
    let token = new_token();
    let hash = hash_of(&token);
    let id = Uuid::new_v4().to_string();
    let access = Access::new(mode);
    let app = db.with_conn(|conn| {
        let name = free_name(conn, &wanted)?;
        conn.execute(
            "INSERT INTO mcp_app (id, name, token_hash, mode, abilities, created_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![id, name, hash, mode.code(), codes_of(&access), now],
        )?;
        Ok(App { id, name, access, created_at: now, last_used_at: None })
    })?;
    Ok(NewApp { app, token })
}

pub(super) fn renew(
    db: &Database,
    id: &str,
    save: impl FnOnce(&str) -> Result<(), String>,
) -> Result<(), String> {
    let token = new_token();
    db.with_conn(|conn| {
        let change = conn.unchecked_transaction()?;
        change.execute(
            "UPDATE mcp_app SET token_hash = ?2 WHERE id = ?1",
            params![id, hash_of(&token)],
        )?;
        match save(&token) {
            Ok(()) => change.commit().map(Ok),
            Err(error) => Ok(Err(error)),
        }
    })?
}

pub fn authenticate(db: &Database, id: &str, token: &str, now: i64) -> Result<Entry, String> {
    let app = match recognize(db, id, token)? {
        Entry::Ready(app) => app,
        other => return Ok(other),
    };
    db.with_conn(|conn| {
        conn.execute(
            "UPDATE mcp_app SET last_used_at = ?2 WHERE id = ?1",
            params![id, now],
        )
    })?;
    Ok(Entry::Ready(App {
        last_used_at: Some(now),
        ..app
    }))
}

pub fn recognize(db: &Database, id: &str, token: &str) -> Result<Entry, String> {
    let offered = hash_of(token);
    db.with_conn(|conn| {
        let found = conn
            .query_row(
                &format!("SELECT {COLUMNS}, token_hash FROM mcp_app WHERE id = ?1"),
                [id],
                |row| Ok((row_of(row)?, row.get::<_, String>(6)?)),
            )
            .optional()?;
        let expected = found
            .as_ref()
            .map_or_else(|| hash_of(""), |(_, hash)| hash.clone());
        let matches = bool::from(offered.as_bytes().ct_eq(expected.as_bytes()));
        let Some((row, _)) = found.filter(|(row, _)| matches && row.readable) else {
            return Ok(Entry::Unknown);
        };
        if !is_on(conn)? {
            return Ok(Entry::TurnedOff);
        }
        Ok(Entry::Ready(row.app))
    })
}

pub fn list(db: &Database) -> Result<Vec<App>, String> {
    db.with_conn(|conn| {
        conn.prepare(&format!("SELECT {COLUMNS} FROM mcp_app ORDER BY rowid"))?
            .query_map([], |row| Ok(row_of(row)?.app))?
            .collect()
    })
}

#[cfg(test)]
pub fn set_access(db: &Database, id: &str, access: &Access) -> Result<bool, String> {
    db.with_conn(|conn| {
        let changed = conn.execute(
            "UPDATE mcp_app SET mode = ?2, abilities = ?3 WHERE id = ?1",
            params![id, access.mode.code(), codes_of(access)],
        )?;
        Ok(changed > 0)
    })
}

pub(super) fn change_access(
    db: &Database,
    id: &str,
    change: impl FnOnce(&mut Access),
) -> Result<Option<App>, String> {
    db.with_conn(|conn| {
        let tx = Transaction::new_unchecked(conn, TransactionBehavior::Immediate)?;
        let found = tx
            .query_row(&format!("SELECT {COLUMNS} FROM mcp_app WHERE id = ?1"), [id], row_of)
            .optional()?;
        let Some(Row { mut app, .. }) = found else {
            return Ok(None);
        };
        change(&mut app.access);
        tx.execute(
            "UPDATE mcp_app SET mode = ?2, abilities = ?3 WHERE id = ?1",
            params![id, app.access.mode.code(), codes_of(&app.access)],
        )?;
        tx.commit()?;
        Ok(Some(app))
    })
}

pub fn disconnect(db: &Database, id: &str) -> Result<bool, String> {
    db.with_conn(|conn| {
        let tx = conn.unchecked_transaction()?;
        let removed = tx.execute("DELETE FROM mcp_app WHERE id = ?1", [id])? > 0;
        if removed {
            tx.execute("DELETE FROM mcp_block WHERE app_id = ?1", [id])?;
            tx.execute("DELETE FROM mcp_allowed WHERE app_id = ?1", [id])?;
        }
        tx.commit()?;
        Ok(removed)
    })
}

pub fn turned_on(db: &Database) -> Result<bool, String> {
    db.with_conn(is_on)
}

pub fn set_turned_on(db: &Database, on: bool) -> Result<(), String> {
    db.with_conn(|conn| super::save_setting(conn, TURNED_ON, if on { "1" } else { "0" }))
}
