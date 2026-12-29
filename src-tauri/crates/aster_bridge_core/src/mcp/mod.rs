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
pub mod activity;
mod aliases;
pub mod apps;
pub mod asking;
mod args;
pub mod blocks;
mod calendar;
mod changes;
mod colors;
mod compose;
mod contacts;
pub mod documents;
pub mod door;
pub mod entries;
mod files;
pub mod gateway;
pub mod keys;
mod mail;
mod news;
pub mod manage;
mod markup;
pub mod people;
pub mod policy;
mod places;
mod prompts;
mod quotes;
pub mod relay;
mod rules;
pub mod requests;
pub(crate) mod scheduled;
mod senders;
mod vacation;
pub mod setup;
mod styles;
pub mod text;
mod unsubscribe;

#[cfg(test)]
mod aliases_tests;
#[cfg(test)]
mod calendar_tests;
#[cfg(test)]
mod changes_tests;
#[cfg(test)]
mod compose_tests;
#[cfg(test)]
mod contacts_tests;
#[cfg(test)]
mod documents_tests;
#[cfg(test)]
mod door_tests;
#[cfg(test)]
mod files_tests;
#[cfg(test)]
mod asking_tests;
#[cfg(test)]
mod hostile_tests;
#[cfg(test)]
mod invitation_tests;
#[cfg(test)]
mod manage_tests;
#[cfg(test)]
mod people_tests;
#[cfg(test)]
mod places_tests;
#[cfg(test)]
mod quotes_tests;
#[cfg(test)]
mod reading_tests;
#[cfg(test)]
mod relay_tests;
#[cfg(test)]
mod news_tests;
#[cfg(test)]
mod requests_tests;
#[cfg(test)]
mod senders_tests;
#[cfg(test)]
mod rules_tests;
#[cfg(test)]
mod scheduled_tests;
#[cfg(test)]
mod vacation_tests;
#[cfg(test)]
mod setup_tests;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod text_tests;

use rusqlite::{Connection, OptionalExtension};

pub const SCHEMA_SQL: &str = "CREATE TABLE IF NOT EXISTS mcp_app (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL UNIQUE COLLATE NOCASE,
    token_hash TEXT NOT NULL,
    mode TEXT NOT NULL,
    abilities TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    last_used_at INTEGER
 );
 CREATE TABLE IF NOT EXISTS mcp_block (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    kind TEXT NOT NULL CHECK(kind IN ('folder','label','sender')),
    value TEXT NOT NULL,
    app_id TEXT NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL,
    UNIQUE (kind, value, app_id)
 );
 CREATE TABLE IF NOT EXISTS mcp_activity (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    at INTEGER NOT NULL,
    app_id TEXT NOT NULL,
    app_name TEXT NOT NULL,
    action TEXT NOT NULL,
    is_change INTEGER NOT NULL,
    items INTEGER NOT NULL,
    outcome TEXT NOT NULL,
    answered_in TEXT,
    covers_burst INTEGER NOT NULL DEFAULT 0
 );
 CREATE INDEX IF NOT EXISTS idx_mcp_activity_at ON mcp_activity(at);
 CREATE TABLE IF NOT EXISTS mcp_allowed (
    app_id TEXT NOT NULL,
    address TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    PRIMARY KEY (app_id, address)
 );
 CREATE TABLE IF NOT EXISTS mcp_setting (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
 );
 CREATE TABLE IF NOT EXISTS mcp_scheduled (
    id TEXT PRIMARY KEY,
    app_id TEXT NOT NULL,
    letter TEXT NOT NULL,
    raw BLOB NOT NULL,
    due_at INTEGER NOT NULL,
    zone TEXT NOT NULL,
    approved INTEGER NOT NULL,
    named_hidden INTEGER NOT NULL,
    state TEXT NOT NULL,
    reason TEXT NOT NULL DEFAULT '',
    finished_at INTEGER,
    notice_at INTEGER,
    accepted_blocks TEXT,
    covers_next INTEGER NOT NULL DEFAULT 0
 );";

pub(crate) fn setting(conn: &Connection, key: &str) -> rusqlite::Result<Option<String>> {
    conn.query_row(
        "SELECT value FROM mcp_setting WHERE key = ?1",
        [key],
        |row| row.get(0),
    )
    .optional()
}

pub(crate) fn save_setting(conn: &Connection, key: &str, value: &str) -> rusqlite::Result<()> {
    conn.execute(
        "INSERT INTO mcp_setting (key, value) VALUES (?1, ?2)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        [key, value],
    )
    .map(|_| ())
}
#[cfg(test)]
mod unsubscribe_tests;
