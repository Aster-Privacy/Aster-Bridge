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
use rand_core::{OsRng, RngCore};
use rusqlite::functions::FunctionFlags;
use rusqlite::{Connection, OptionalExtension};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use zeroize::Zeroize;

use crate::message_render::shows_every_picture;

mod history;
pub(crate) mod owner;
#[cfg(test)]
pub(crate) use history::page_size_bytes;

const KEYRING_DB_USER: &str = "db-encryption-key-v1";

pub const SENDER_RECHECK_META_KEY: &str = "sender_recheck_due";
pub const SENDER_HELD_META_KEY: &str = "sender_held";
pub const ACCOUNT_UNBOUND_SENDERS_KEPT: usize = 512;

pub fn hold_sender_meta(meta: &mut serde_json::Map<String, serde_json::Value>) {
    meta.insert(SENDER_HELD_META_KEY.to_string(), serde_json::json!(true));
    meta.insert("sender_unverified".to_string(), serde_json::json!(true));
    meta.remove("reply_to");
    meta.remove("cc");
    meta.remove(crate::crypto::sealed_details::SEALED_DETAILS_META_KEY);
}

pub fn meta_sender_held(meta: &serde_json::Value) -> bool {
    meta.get(SENDER_HELD_META_KEY).and_then(serde_json::Value::as_bool).unwrap_or(false)
}

fn held_raw_headers(conn: &Connection, aster_id: &str, incoming: Option<&str>) -> rusqlite::Result<Option<String>> {
    merged_raw_headers(conn, aster_id, incoming, true)
}

fn write_body_in(
    conn: &Connection,
    aster_id: &str,
    body_text: &str,
    raw_headers: Option<&str>,
    keep_unverified: bool,
) -> rusqlite::Result<()> {
    let body = strip_c0_controls(body_text);
    let size = crate::message_render::crlf_normalized_len(&body) as i64;
    match raw_headers {
        Some(rh) => conn.execute(
            "UPDATE message_cache SET body_cached=1, body_text=?2, size=?3, raw_headers=?4 WHERE aster_id=?1",
            rusqlite::params![
                aster_id,
                body,
                size,
                merged_raw_headers(conn, aster_id, Some(rh), keep_unverified)?
            ],
        )?,
        None => conn.execute(
            "UPDATE message_cache SET body_cached=1, body_text=?2, size=?3 WHERE aster_id=?1",
            rusqlite::params![aster_id, body, size],
        )?,
    };
    if raw_headers.is_some() {
        refresh_thread_keys_on(conn, aster_id)?;
    }
    Ok(())
}

fn merged_raw_headers(
    conn: &Connection,
    aster_id: &str,
    incoming: Option<&str>,
    keep_unverified: bool,
) -> rusqlite::Result<Option<String>> {
    let current: Option<String> = conn
        .query_row(
            "SELECT raw_headers FROM message_cache WHERE aster_id = ?1",
            rusqlite::params![aster_id],
            |r| r.get::<_, Option<String>>(0),
        )
        .optional()?
        .flatten();
    let current = current
        .as_deref()
        .and_then(|text| serde_json::from_str::<serde_json::Value>(text).ok());
    let held = current.as_ref().is_some_and(meta_sender_held);
    let unverified = keep_unverified
        && current.as_ref().is_some_and(crate::message_render::sender_unverified);
    if !held && !unverified {
        return Ok(incoming.map(str::to_string));
    }
    let mut meta = match incoming.and_then(|text| serde_json::from_str::<serde_json::Value>(text).ok()) {
        Some(serde_json::Value::Object(meta)) => meta,
        _ => serde_json::Map::new(),
    };
    if held {
        hold_sender_meta(&mut meta);
    } else {
        meta.insert("sender_unverified".to_string(), serde_json::json!(true));
        if let Some(since) = current.as_ref().and_then(|value| value.get(SENDER_RECHECK_META_KEY)) {
            meta.entry(SENDER_RECHECK_META_KEY).or_insert_with(|| since.clone());
        }
    }
    Ok(Some(serde_json::Value::Object(meta).to_string()))
}

fn to_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push(char::from_digit((b >> 4) as u32, 16).unwrap());
        s.push(char::from_digit((b & 0x0f) as u32, 16).unwrap());
    }
    s
}

fn from_hex(s: &str) -> Result<[u8; 32], String> {
    let bytes = s.as_bytes();
    if bytes.len() != 64 {
        return Err("db key must be 64 hex chars".to_string());
    }
    let mut out = [0u8; 32];
    for (i, chunk) in bytes.as_chunks::<2>().0.iter().enumerate() {
        let hi = (chunk[0] as char)
            .to_digit(16)
            .ok_or_else(|| "invalid hex".to_string())?;
        let lo = (chunk[1] as char)
            .to_digit(16)
            .ok_or_else(|| "invalid hex".to_string())?;
        out[i] = ((hi << 4) | lo) as u8;
    }
    Ok(out)
}

pub fn forget_db_key() -> Result<(), String> {
    crate::secrets::delete(KEYRING_DB_USER)
}

fn get_or_create_db_key() -> Result<[u8; 32], String> {
    match crate::secrets::get(KEYRING_DB_USER).map_err(|e| format!("db key: {}", e))? {
        Some(mut hex) => {
            let result = from_hex(hex.trim());
            hex.zeroize();
            result
        }
        None => {
            let mut key = [0u8; 32];
            OsRng.fill_bytes(&mut key);
            let mut hex = to_hex(&key);
            let stored = crate::secrets::set(KEYRING_DB_USER, &hex);
            hex.zeroize();
            stored.map_err(|e| format!("db key: {}", e))?;
            Ok(key)
        }
    }
}

fn apply_key(conn: &Connection, key: &[u8; 32]) -> Result<(), String> {
    let mut hex = to_hex(key);
    let res = conn.execute_batch(&format!("PRAGMA key = \"x'{}'\";", hex));
    hex.zeroize();
    res.map_err(|e| e.to_string())
}

fn is_transient_db_error(message: &str) -> bool {
    const MARKERS: [&str; 10] = [
        "is locked",
        "database is busy",
        "disk i/o error",
        "database or disk is full",
        "readonly database",
        "read-only",
        "out of memory",
        "unable to open database file",
        "interrupted",
        "locking protocol",
    ];
    let lower = message.to_ascii_lowercase();
    MARKERS.iter().any(|m| lower.contains(m))
}

fn readable_state(conn: &Connection) -> Result<bool, String> {
    match conn.query_row("SELECT count(*) FROM sqlite_master", [], |_| Ok(())) {
        Ok(()) => Ok(true),
        Err(e) => {
            let message = e.to_string();
            if is_transient_db_error(&message) {
                Err(format!("could not read the database: {}", message))
            } else {
                Ok(false)
            }
        }
    }
}

fn is_readable(conn: &Connection) -> bool {
    matches!(readable_state(conn), Ok(true))
}

fn assert_cipher_active(conn: &Connection) -> Result<(), String> {
    let version: Option<String> = conn
        .query_row("PRAGMA cipher_version", [], |r| r.get(0))
        .ok();
    match version {
        Some(v) if !v.trim().is_empty() => Ok(()),
        _ => Err(
            "SQLCipher is not active - refusing to operate on an unencrypted database".to_string(),
        ),
    }
}

const DB_FILE_SUFFIXES: [&str; 3] = ["", "-wal", "-shm"];

fn sibling_path(db_path: &Path, suffix: &str) -> PathBuf {
    let mut os = db_path.as_os_str().to_os_string();
    os.push(suffix);
    PathBuf::from(os)
}

fn plaintext_backup_path(db_path: &Path) -> PathBuf {
    sibling_path(db_path, ".plain")
}

fn copied_backup_marker_path(db_path: &Path) -> PathBuf {
    sibling_path(db_path, ".plain.copied")
}

fn mark_backup_copied(db_path: &Path) -> Result<(), String> {
    let marker = copied_backup_marker_path(db_path);
    std::fs::write(&marker, b"1").map_err(|e| e.to_string())?;
    sync_file(&marker);
    crate::atomic_file::sync_parent_dir(db_path);
    Ok(())
}

fn clear_backup_copied_marker(db_path: &Path) {
    let marker = copied_backup_marker_path(db_path);
    if let Err(e) = std::fs::remove_file(&marker) {
        if e.kind() != std::io::ErrorKind::NotFound {
            tracing::warn!("could not remove {}: {}", marker.display(), e);
        }
    }
}

fn older_plaintext_copies(db_path: &Path) -> Vec<PathBuf> {
    let (Some(dir), Some(live)) = (db_path.parent(), db_path.file_name().and_then(|n| n.to_str())) else {
        return Vec::new();
    };
    let prefix = format!("{}.plain.", live);
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut bases: Vec<PathBuf> = entries
        .filter_map(|e| e.ok())
        .filter_map(|e| e.file_name().to_str().map(str::to_string))
        .filter_map(|name| {
            let rest = name.strip_prefix(&prefix)?;
            let digits = DB_FILE_SUFFIXES
                .iter()
                .filter(|s| !s.is_empty())
                .find_map(|s| rest.strip_suffix(s))
                .unwrap_or(rest);
            (!digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()))
                .then(|| dir.join(format!("{}{}", prefix, digits)))
        })
        .collect();
    bases.sort();
    bases.dedup();
    bases
}

fn retire_copied_backup(db_path: &Path, shred: ShredFn<'_>) {
    let backup = plaintext_backup_path(db_path);
    let retired = shred(&backup).and_then(|()| {
        older_plaintext_copies(db_path)
            .iter()
            .try_for_each(|older| shred(older))
    });
    match retired {
        Ok(()) => clear_backup_copied_marker(db_path),
        Err(e) => tracing::warn!(
            "encrypted database is in place but the plaintext copy remains until the next start: {}",
            e
        ),
    }
}

fn quote_identifier(name: &str) -> String {
    format!("\"{}\"", name.replace('"', "\"\""))
}

fn table_row_counts(conn: &Connection) -> Result<Vec<(String, i64)>, String> {
    let names: Vec<String> = {
        let mut stmt = conn
            .prepare(
                "SELECT name FROM sqlite_master WHERE type = 'table' AND rootpage > 0 \
                 AND name NOT LIKE 'sqlite!_%' ESCAPE '!' ORDER BY name",
            )
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map([], |r| r.get::<_, String>(0))
            .map_err(|e| e.to_string())?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| e.to_string())?;
        rows
    };
    let mut counts = Vec::with_capacity(names.len());
    for name in names {
        let count: i64 = conn
            .query_row(
                &format!("SELECT count(*) FROM {}", quote_identifier(&name)),
                [],
                |r| r.get(0),
            )
            .map_err(|e| e.to_string())?;
        counts.push((name, count));
    }
    Ok(counts)
}

fn holds_same_rows(conn: &Connection, expected: &[(String, i64)]) -> bool {
    expected.iter().all(|(name, count)| {
        conn.query_row(
            &format!("SELECT count(*) FROM {}", quote_identifier(name)),
            [],
            |r| r.get::<_, i64>(0),
        )
        .map(|found| found == *count)
        .unwrap_or(false)
    })
}

fn export_encrypted(conn: &Connection, enc_path: &Path, key: &[u8; 32]) -> Result<(), String> {
    let mut hex = to_hex(key);
    let export = conn.execute_batch(&format!(
        "ATTACH DATABASE '{}' AS encrypted KEY \"x'{}'\";
         SELECT sqlcipher_export('encrypted');
         DETACH DATABASE encrypted;",
        enc_path.to_string_lossy().replace('\'', "''"),
        hex
    ));
    hex.zeroize();
    export.map_err(|e| format!("sqlcipher_export: {}", e))
}

fn sync_file(path: &Path) {
    let synced = std::fs::OpenOptions::new()
        .write(true)
        .open(path)
        .and_then(|f| f.sync_all());
    if let Err(e) = synced {
        tracing::warn!("could not flush {} to disk: {}", path.display(), e);
    }
}

type RenameFn<'a> = &'a dyn Fn(&Path, &Path) -> std::io::Result<()>;
type ShredFn<'a> = &'a dyn Fn(&Path) -> Result<(), String>;

fn move_db_files(from: &Path, to: &Path, rename: RenameFn<'_>) -> std::io::Result<()> {
    for suffix in DB_FILE_SUFFIXES {
        let source = sibling_path(from, suffix);
        if source.exists() {
            rename(&source, &sibling_path(to, suffix))?;
        }
    }
    Ok(())
}

fn shred_db_files(db_path: &Path) -> Result<(), String> {
    let mut failed = Vec::new();
    for suffix in DB_FILE_SUFFIXES {
        let path = sibling_path(db_path, suffix);
        if !path.is_file() {
            continue;
        }
        best_effort_overwrite(&path);
        if let Err(e) = std::fs::remove_file(&path) {
            failed.push(format!("{} ({})", path.display(), e));
        }
    }
    if failed.is_empty() {
        Ok(())
    } else {
        Err(format!("could not remove {}", failed.join(", ")))
    }
}

fn migrate_plaintext_to_encrypted(db_path: &Path, key: &[u8; 32]) -> Result<(), String> {
    migrate_plaintext_with_rename(db_path, key, &|from: &Path, to: &Path| {
        std::fs::rename(from, to)
    })
}

fn migrate_plaintext_with_rename(
    db_path: &Path,
    key: &[u8; 32],
    rename: RenameFn<'_>,
) -> Result<(), String> {
    migrate_plaintext_with_hooks(db_path, key, rename, &shred_db_files)
}

fn migrate_plaintext_with_hooks(
    db_path: &Path,
    key: &[u8; 32],
    rename: RenameFn<'_>,
    shred: ShredFn<'_>,
) -> Result<(), String> {
    let plaintext = Connection::open(db_path).map_err(|e| e.to_string())?;
    if !is_readable(&plaintext) {
        return Err(
            "bridge.db exists but is neither plaintext nor decryptable with the stored key"
                .to_string(),
        );
    }

    let _ = plaintext.pragma_update(None, "journal_mode", "DELETE");
    let expected = table_row_counts(&plaintext)?;

    let enc_path = db_path.with_extension("db.enc");
    let _ = std::fs::remove_file(&enc_path);

    let exported = export_encrypted(&plaintext, &enc_path, key);
    drop(plaintext);
    if let Err(e) = exported {
        let _ = std::fs::remove_file(&enc_path);
        return Err(e);
    }
    sync_file(&enc_path);

    let verified = (|| -> Result<bool, String> {
        let verify = Connection::open(&enc_path).map_err(|e| e.to_string())?;
        apply_key(&verify, key)?;
        Ok(assert_cipher_active(&verify).is_ok()
            && is_readable(&verify)
            && table_row_counts(&verify).map(|found| found == expected).unwrap_or(false))
    })();
    if !matches!(verified, Ok(true)) {
        let _ = std::fs::remove_file(&enc_path);
        return Err("encrypted migration copy failed verification".to_string());
    }

    let backup = plaintext_backup_path(db_path);
    clear_backup_copied_marker(db_path);
    if backup.exists() {
        let aside = sibling_path(db_path, &format!(".plain.{}", unix_millis()));
        if let Err(e) = move_db_files(&backup, &aside, rename) {
            let _ = std::fs::remove_file(&enc_path);
            return Err(format!("move an older plaintext copy aside: {}", e));
        }
    }

    if let Err(e) = move_db_files(db_path, &backup, rename) {
        let _ = move_db_files(&backup, db_path, rename);
        let _ = std::fs::remove_file(&enc_path);
        return Err(format!("set the plaintext database aside: {}", e));
    }

    if let Err(e) = rename(&enc_path, db_path) {
        let restored = move_db_files(&backup, db_path, rename);
        let _ = std::fs::remove_file(&enc_path);
        return Err(match restored {
            Ok(()) => format!("swap encrypted db into place: {}", e),
            Err(r) => format!(
                "swap encrypted db into place: {} (plaintext kept at {}: {})",
                e,
                backup.display(),
                r
            ),
        });
    }
    crate::atomic_file::sync_parent_dir(db_path);

    if let Err(e) = mark_backup_copied(db_path) {
        tracing::warn!("could not record that the plaintext copy was moved over: {}", e);
    }
    retire_copied_backup(db_path, shred);
    Ok(())
}

fn restore_plaintext_backup(db_path: &Path) -> Result<(), String> {
    let backup = plaintext_backup_path(db_path);
    tracing::warn!(
        "an earlier switch to the encrypted database did not finish; restoring {}",
        backup.display()
    );
    for suffix in ["-wal", "-shm"] {
        let stray = sibling_path(db_path, suffix);
        if stray.exists() && !sibling_path(&backup, suffix).exists() {
            let _ = std::fs::remove_file(&stray);
        }
    }
    move_db_files(&backup, db_path, &|from: &Path, to: &Path| std::fs::rename(from, to))
        .map_err(|e| format!("restore plaintext database from {}: {}", backup.display(), e))
}

fn discard_copied_plaintext_backup(conn: &Connection, db_path: &Path) {
    let backup = plaintext_backup_path(db_path);
    if copied_backup_marker_path(db_path).is_file() {
        retire_copied_backup(db_path, &shred_db_files);
        return;
    }
    if !backup.is_file() {
        if let Err(e) = shred_db_files(&backup) {
            tracing::warn!("could not remove the plaintext journal files: {}", e);
        }
        return;
    }
    let expected = match Connection::open(&backup) {
        Ok(plain) if is_readable(&plain) => table_row_counts(&plain),
        _ => Err("not readable as plaintext".to_string()),
    };
    match expected {
        Ok(expected) if holds_same_rows(conn, &expected) => {
            if let Err(e) = shred_db_files(&backup) {
                tracing::warn!("could not remove the plaintext copy: {}", e);
            }
        }
        Ok(_) => tracing::warn!(
            "keeping {} because the encrypted database does not hold the same rows",
            backup.display()
        ),
        Err(e) => tracing::warn!("keeping {}: {}", backup.display(), e),
    }
}

fn best_effort_overwrite(path: &Path) {
    use std::io::Write;
    let len = match std::fs::metadata(path) {
        Ok(m) => m.len(),
        Err(_) => return,
    };
    let mut f = match std::fs::OpenOptions::new().write(true).open(path) {
        Ok(f) => f,
        Err(_) => return,
    };
    let zeros = [0u8; 64 * 1024];
    let mut remaining = len;
    while remaining > 0 {
        let n = remaining.min(zeros.len() as u64) as usize;
        if f.write_all(&zeros[..n]).is_err() {
            break;
        }
        remaining -= n as u64;
    }
    let _ = f.flush();
    let _ = f.sync_all();
}

fn is_old_copy(live: &str, name: &str) -> bool {
    name.len() > live.len() + 1 && name.starts_with(live) && name.as_bytes()[live.len()] == b'.'
}

fn is_cache_file(live: &str, name: &str) -> bool {
    name == live || is_old_copy(live, name) || ["-wal", "-shm", "-journal"].iter().any(|suffix| {
        name.strip_prefix(live) == Some(suffix)
    })
}

fn shred_files_where(db_path: &Path, keep: impl Fn(&str, &str) -> bool) -> Result<(), String> {
    let (Some(dir), Some(live)) = (db_path.parent(), db_path.file_name().and_then(|n| n.to_str())) else {
        return Ok(());
    };
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(format!("could not list {}: {}", dir.display(), e)),
    };
    let mut failed = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        if !keep(live, name) {
            continue;
        }
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        best_effort_overwrite(&path);
        if let Err(e) = std::fs::remove_file(&path) {
            failed.push(format!("{} ({})", name, e));
        }
    }
    if failed.is_empty() {
        Ok(())
    } else {
        Err(format!("could not delete {}", failed.join(", ")))
    }
}

pub fn remove_old_copies(data_dir: &Path) -> Result<(), String> {
    shred_files_where(&data_dir.join("bridge.db"), is_old_copy)
}

pub fn destroy_cache_files(data_dir: &Path) -> Result<(), String> {
    shred_files_where(&data_dir.join("bridge.db"), is_cache_file)
}

fn plaintext_is_readable(db_path: &Path) -> bool {
    match Connection::open(db_path) {
        Ok(c) => is_readable(&c),
        Err(_) => false,
    }
}

fn quarantine_unreadable_db(db_path: &Path) -> Result<(), String> {
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0);
    let dest = db_path.with_extension(format!("db.unreadable.{}", stamp));
    if db_path.exists() {
        tracing::warn!(
            "database could not be decrypted with the stored key; quarantining to {}",
            dest.display()
        );
        std::fs::rename(db_path, &dest)
            .map_err(|e| format!("quarantine unreadable db: {}", e))?;
    }
    let _ = std::fs::remove_file(db_path.with_extension("db-wal"));
    let _ = std::fs::remove_file(db_path.with_extension("db-shm"));
    Ok(())
}

const OUTBOX_TABLE_SQL: &str = "CREATE TABLE IF NOT EXISTS outbox (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    raw_mime BLOB NOT NULL,
    envelope_from TEXT NOT NULL,
    envelope_to TEXT NOT NULL,
    queued_at INTEGER NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0,
    last_attempt_at INTEGER,
    last_error TEXT,
    status TEXT NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','sending','sent','failed')),
    app_id TEXT,
    needs_automatic INTEGER NOT NULL DEFAULT 0,
    retried_at INTEGER
);";

const REQUIRED_COLUMNS: &[(&str, &[&str])] = &[
    ("uid_map", &["aster_id", "folder", "imap_uid"]),
    (
        "message_cache",
        &[
            "aster_id",
            "folder",
            "subject",
            "sender",
            "recipients",
            "date",
            "flags",
            "size",
            "body_cached",
            "body_text",
            "raw_headers",
            "created_at",
            "thread_id",
            "message_id",
            "attachments_state",
            "attachment_attempts",
        ],
    ),
    (
        "app_passwords",
        &["id", "label", "hash", "created_at", "last_used_at", "last_client", "use_count"],
    ),
    ("sync_state", &["key", "value"]),
    (
        "jmap_mailbox",
        &["id", "name", "parent_id", "role", "sort_order", "folder_label"],
    ),
    (
        "custom_folder",
        &["label_token", "server_id", "name", "parent_token", "sort_order", "created_at"],
    ),
    ("message_thread_key", &["msg_key", "aster_id", "learned"]),
    ("jmap_state", &["type", "counter"]),
    ("jmap_change_log", &["seq", "type", "state", "object_id", "op", "ts"]),
    ("jmap_blob", &["blob_id", "data", "content_type", "size", "created_ts"]),
    (
        "jmap_submission",
        &["id", "email_id", "thread_id", "identity_id", "envelope", "send_at", "undo_status"],
    ),
    ("envelope_nonces", &["aster_id", "nonce", "first_seen"]),
    (
        "message_attachment",
        &["aster_id", "seq", "name", "content_type", "content_id", "is_inline", "size", "data"],
    ),
    (
        "outbox",
        &[
            "id",
            "raw_mime",
            "envelope_from",
            "envelope_to",
            "queued_at",
            "attempts",
            "last_attempt_at",
            "last_error",
            "status",
        ],
    ),
    ("pending_flag_push", &["aster_id", "bit", "value", "attempts", "queued_at"]),
];

fn table_columns(conn: &Connection, table: &str) -> Result<Vec<String>, String> {
    let mut stmt = conn
        .prepare(&format!("PRAGMA table_info(\"{}\")", table))
        .map_err(|e| e.to_string())?;
    let columns = stmt
        .query_map([], |row| row.get::<_, String>(1))
        .map_err(|e| e.to_string())?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| e.to_string());
    columns
}

fn unix_millis() -> u128 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0)
}

fn repair_outbox_table(conn: &Connection) -> Result<(), String> {
    let columns = table_columns(conn, "outbox")?;
    let has = |name: &str| columns.iter().any(|c| c == name);

    let core = ["id", "raw_mime", "envelope_from", "envelope_to", "queued_at"];
    if !core.iter().all(|c| has(c)) {
        let aside = format!("outbox_incompatible_{}", unix_millis());
        tracing::warn!(
            "outbox table has an unrecognized layout ({}); moving it to {} and recreating it",
            columns.join(", "),
            aside
        );
        conn.execute_batch(&format!("ALTER TABLE outbox RENAME TO \"{}\";", aside))
            .map_err(|e| e.to_string())?;
        conn.execute_batch(OUTBOX_TABLE_SQL).map_err(|e| e.to_string())?;
        return Ok(());
    }

    let additions = [
        ("attempts", "INTEGER NOT NULL DEFAULT 0"),
        ("last_attempt_at", "INTEGER"),
        ("last_error", "TEXT"),
        (
            "status",
            "TEXT NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','sending','sent','failed'))",
        ),
        ("app_id", "TEXT"),
        ("needs_automatic", "INTEGER NOT NULL DEFAULT 0"),
        ("retried_at", "INTEGER"),
    ];
    for (name, decl) in additions {
        if !has(name) {
            tracing::warn!("outbox table is missing column {}; adding it", name);
            conn.execute_batch(&format!("ALTER TABLE outbox ADD COLUMN {} {};", name, decl))
                .map_err(|e| e.to_string())?;
        }
    }
    Ok(())
}

fn verify_required_columns(conn: &Connection) -> Result<(), String> {
    for (table, required) in REQUIRED_COLUMNS {
        let columns = table_columns(conn, table)?;
        let missing: Vec<&str> = required
            .iter()
            .copied()
            .filter(|name| !columns.iter().any(|c| c == name))
            .collect();
        if !missing.is_empty() {
            return Err(format!(
                "table {} is missing columns: {}",
                table,
                missing.join(", ")
            ));
        }
    }
    Ok(())
}

fn quarantine_incompatible_db(db_path: &Path, reason: &str) -> Result<(), String> {
    let dest = db_path.with_extension(format!("db.incompatible.{}", unix_millis()));
    tracing::warn!(
        "database schema could not be prepared ({}); moving it to {} and starting with a fresh database",
        reason,
        dest.display()
    );
    eprintln!(
        "bridge.db has an incompatible schema ({}); moved to {} and created a fresh database",
        reason,
        dest.display()
    );
    std::fs::rename(db_path, &dest).map_err(|e| {
        format!(
            "database schema is incompatible ({}) and it could not be moved aside: {}",
            reason, e
        )
    })?;
    for suffix in ["-wal", "-shm"] {
        let mut from = db_path.as_os_str().to_os_string();
        from.push(suffix);
        let from = PathBuf::from(from);
        if from.exists() {
            let mut to = dest.as_os_str().to_os_string();
            to.push(suffix);
            let _ = std::fs::rename(&from, PathBuf::from(to));
        }
    }
    Ok(())
}

fn open_keyed(db_path: &Path, key: &[u8; 32]) -> Result<Connection, String> {
    if !db_path.exists() && plaintext_backup_path(db_path).is_file() {
        restore_plaintext_backup(db_path)?;
    }
    if db_path.exists() {
        let probe = Connection::open(db_path).map_err(|e| e.to_string())?;
        apply_key(&probe, key)?;
        let readable = readable_state(&probe)?;
        drop(probe);
        if !readable {
            if plaintext_is_readable(db_path) {
                migrate_plaintext_to_encrypted(db_path, key)?;
            } else {
                clear_backup_copied_marker(db_path);
                quarantine_unreadable_db(db_path)?;
            }
        }
    }

    let conn = Connection::open(db_path).map_err(|e| e.to_string())?;
    apply_key(&conn, key)?;
    assert_cipher_active(&conn)?;
    if !is_readable(&conn) {
        return Err("failed to open encrypted database".to_string());
    }
    discard_copied_plaintext_backup(&conn, db_path);
    add_functions(&conn).map_err(|e| e.to_string())?;
    Ok(conn)
}

fn add_functions(conn: &Connection) -> rusqlite::Result<()> {
    let flags = FunctionFlags::SQLITE_UTF8 | FunctionFlags::SQLITE_DETERMINISTIC | FunctionFlags::SQLITE_INNOCUOUS;
    conn.create_scalar_function("shows_every_picture", 2, flags, |call| {
        let body = String::from_utf8_lossy(call.get_raw(0).as_bytes().unwrap_or_default());
        let ids = call.get_raw(1).as_str().ok().and_then(|ids| serde_json::from_str::<Vec<String>>(ids).ok());
        Ok(ids.is_some_and(|ids| shows_every_picture(&body, &ids)))
    })
}

pub(crate) fn strip_c0_controls(s: &str) -> String {
    s.chars()
        .filter(|c| !c.is_control() || matches!(c, '\t' | '\n' | '\r'))
        .collect()
}

fn restrict_db_file_permissions(db_path: &Path) {
    let mut paths = vec![db_path.to_path_buf()];
    for suffix in ["-wal", "-shm", "-journal"] {
        let mut os = db_path.as_os_str().to_os_string();
        os.push(suffix);
        paths.push(PathBuf::from(os));
    }
    for p in paths {
        if !p.exists() {
            continue;
        }
        if let Err(e) = crate::system_tools::restrict_to_current_user(&p) {
            tracing::warn!("{}", e);
        }
    }
}

pub fn without_starving_the_runtime<F, R>(f: F) -> R
where
    F: FnOnce() -> R,
{
    match tokio::runtime::Handle::try_current() {
        Ok(handle)
            if handle.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread =>
        {
            tokio::task::block_in_place(f)
        }
        _ => f(),
    }
}

const WIRE_SIZE_REVISION: i64 = 1;
const PIN_EVIDENCE_REVISION: i64 = 3;
const THREAD_KEY_REVISION: i64 = 4;
const NOTE_RECHECK_REVISION: i64 = 5;
const PENDING_CLEAR_MARKER: &str = "user_data_clear_pending";
const CLEAR_ATTEMPTS: u32 = 5;
const CLEAR_RETRY_DELAY: std::time::Duration = std::time::Duration::from_millis(200);

const SENDER_KEY_CHECKS_KEPT: i64 = 50_000;

const USER_DATA_TABLES: &[&str] = &[
    "message_thread_key",
    "message_cache",
    "system_message",
    "attachment_note_recheck",
    "server_echo",
    "message_keywords",
    "message_tag",
    "custom_tag",
    "custom_tag_alias",
    "builtin_tag_slot",
    "custom_folder",
    "message_attachment",
    "message_fts",
    "uid_map",
    "app_passwords",
    "sync_state",
    "jmap_mailbox",
    "jmap_state",
    "jmap_change_log",
    "jmap_blob",
    "jmap_submission",
    "envelope_nonces",
    "envelope_nonce_superseded",
    "recipient_key_pin",
    "account_bound_floor",
    "account_unbound_opening",
    "sender_key_check",
    "outbox",
    "pending_flag_push",
    "mcp_app",
    "mcp_block",
    "mcp_allowed",
    "mcp_activity",
    "mcp_setting",
    "mcp_scheduled",
    "sqlite_sequence",
];

fn pin_write_time() -> i64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn read_pin_row(
    conn: &Connection,
    pin_id: &str,
) -> rusqlite::Result<Option<crate::crypto::recipient_trust::RecipientPin>> {
    use rusqlite::OptionalExtension;
    conn.query_row(
        "SELECT identity_fingerprint, owner_fingerprint, pq_seen, flagged,
                pq_fingerprint, transcript_bound, binding_epoch, binding_fingerprint,
                hosted, address_rooted, signature_level, x3dh_floor,
                root_evidence, unverified_notice, opk_seen, opk_grace_at,
                retired_fingerprints, pending_identity, first_account_key,
                owner_origin, owner_saved_at
         FROM recipient_key_pin WHERE pin_id = ?1",
        [pin_id],
        |r| {
            Ok(crate::crypto::recipient_trust::RecipientPin {
                identity_fingerprint: r.get(0)?,
                owner_fingerprint: r.get(1)?,
                pq_seen: r.get::<_, i64>(2)? != 0,
                flagged: r.get::<_, i64>(3)? != 0,
                pq_fingerprint: r.get(4)?,
                transcript_bound: r.get::<_, i64>(5)? != 0,
                binding_epoch: r.get(6)?,
                binding_fingerprint: r.get(7)?,
                hosted: r.get::<_, i64>(8)? != 0,
                address_rooted: r.get::<_, i64>(9)? != 0,
                signature_level: r.get(10)?,
                x3dh_floor: r.get(11)?,
                root_evidence: r.get(12)?,
                unverified_notice: r.get(13)?,
                opk_seen: r.get::<_, i64>(14)? != 0,
                opk_grace_at: r.get(15)?,
                retired_fingerprints: r
                    .get::<_, String>(16)?
                    .split(',')
                    .filter(|value| !value.is_empty())
                    .map(str::to_string)
                    .collect(),
                pending_identity: r.get(17)?,
                first_account_key: r.get(18)?,
                owner_origin: r.get(19)?,
                owner_saved_at: r.get(20)?,
            })
        },
    )
    .optional()
}

fn write_pin_row(
    conn: &Connection,
    pin_id: &str,
    pin: &crate::crypto::recipient_trust::RecipientPin,
    now: i64,
) -> rusqlite::Result<()> {
    conn.execute(
        "INSERT INTO recipient_key_pin
            (pin_id, identity_fingerprint, owner_fingerprint, pq_seen, flagged, updated_at,
             pq_fingerprint, transcript_bound, binding_epoch, binding_fingerprint, hosted,
             address_rooted, signature_level, x3dh_floor, root_evidence, unverified_notice,
             opk_seen, opk_grace_at, retired_fingerprints, pending_identity, first_account_key,
             owner_origin, owner_saved_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21, ?22, ?23)
         ON CONFLICT(pin_id) DO UPDATE SET
            identity_fingerprint = excluded.identity_fingerprint,
            owner_fingerprint = excluded.owner_fingerprint,
            pq_seen = excluded.pq_seen,
            flagged = excluded.flagged,
            updated_at = excluded.updated_at,
            pq_fingerprint = excluded.pq_fingerprint,
            transcript_bound = excluded.transcript_bound,
            binding_epoch = excluded.binding_epoch,
            binding_fingerprint = excluded.binding_fingerprint,
            hosted = excluded.hosted,
            address_rooted = excluded.address_rooted,
            signature_level = excluded.signature_level,
            x3dh_floor = excluded.x3dh_floor,
            root_evidence = excluded.root_evidence,
            unverified_notice = excluded.unverified_notice,
            opk_seen = excluded.opk_seen,
            opk_grace_at = excluded.opk_grace_at,
            retired_fingerprints = excluded.retired_fingerprints,
            pending_identity = excluded.pending_identity,
            first_account_key = excluded.first_account_key,
            owner_origin = excluded.owner_origin,
            owner_saved_at = excluded.owner_saved_at",
        rusqlite::params![
            pin_id,
            pin.identity_fingerprint,
            pin.owner_fingerprint,
            pin.pq_seen as i64,
            pin.flagged as i64,
            now,
            pin.pq_fingerprint,
            pin.transcript_bound as i64,
            pin.binding_epoch,
            pin.binding_fingerprint,
            pin.hosted as i64,
            pin.address_rooted as i64,
            pin.signature_level,
            pin.x3dh_floor,
            pin.root_evidence,
            pin.unverified_notice,
            pin.opk_seen as i64,
            pin.opk_grace_at,
            pin.retired_fingerprints.join(","),
            pin.pending_identity,
            pin.first_account_key,
            pin.owner_origin,
            pin.owner_saved_at
        ],
    )?;
    Ok(())
}

fn read_pending_notices(conn: &Connection) -> rusqlite::Result<Vec<(String, String)>> {
    let mut stmt = conn.prepare(
        "SELECT pin_id, identity_fingerprint, owner_fingerprint, pq_fingerprint, pending_identity
         FROM recipient_key_pin WHERE unverified_notice = ?1 ORDER BY pin_id",
    )?;
    let rows = stmt
        .query_map([crate::crypto::recipient_trust::UNVERIFIED_NOTICE_PENDING], |r| {
            let pin_id: String = r.get(0)?;
            let mark = crate::crypto::recipient_trust::notice_mark(
                &pin_id,
                &r.get::<_, String>(1)?,
                &r.get::<_, String>(2)?,
                &r.get::<_, String>(3)?,
                &r.get::<_, String>(4)?,
            );
            Ok((pin_id, mark))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows)
}

const OPENING_RECORD_TABLES: &[&str] = &[
    "opened_bootstrap",
    "message_copy_format",
    "opened_recovery_copy",
    "opening_record_settled",
    "opening_record_evicted",
    "opening_record_filter_key",
    "lane_sender_record",
];
const EVICTED_FILTER_BITS: usize = 1 << 21;
const EVICTED_FILTER_BYTES: usize = EVICTED_FILTER_BITS / 8;
const EVICTED_FILTER_HASHES: usize = 8;
const EVICTED_FILTER_FILL_LIMIT: usize = EVICTED_FILTER_BITS / 4;
const EVICTED_FILTER_KEY_LEN: usize = 32;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpeningOwner {
    pub aster_id: String,
    pub unrecorded: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpeningLookup {
    pub owner: Option<OpeningOwner>,
    pub unknown_history: bool,
}

fn evicted_positions(filter_key: &[u8], value: &str) -> [usize; EVICTED_FILTER_HASHES] {
    use hmac::{Hmac, Mac};

    let mut mac = <Hmac<sha2::Sha256> as Mac>::new_from_slice(filter_key).expect("hmac accepts any key length");
    mac.update(value.as_bytes());
    let digest = mac.finalize().into_bytes();
    let mut positions = [0usize; EVICTED_FILTER_HASHES];
    for (index, chunk) in digest.as_chunks::<4>().0.iter().enumerate() {
        let word = u32::from_be_bytes(*chunk) as usize;
        positions[index] = word % EVICTED_FILTER_BITS;
    }
    positions
}

fn evicted_filter_has(filter_key: &[u8], filter: &[u8], value: &str) -> bool {
    evicted_positions(filter_key, value)
        .iter()
        .all(|bit| filter[bit / 8] & (1 << (bit % 8)) != 0)
}

fn evicted_filter_add(filter_key: &[u8], filter: &mut [u8], value: &str) {
    for bit in evicted_positions(filter_key, value) {
        filter[bit / 8] |= 1 << (bit % 8);
    }
}

fn evicted_filter_saturated(filter: &[u8]) -> bool {
    filter.iter().map(|byte| byte.count_ones() as usize).sum::<usize>() > EVICTED_FILTER_FILL_LIMIT
}

fn evicted_filter_state(conn: &Connection, account_id: &str) -> rusqlite::Result<(Option<Vec<u8>>, Option<Vec<u8>>)> {
    let filter = conn
        .query_row("SELECT bits FROM opening_record_evicted WHERE account_id = ?1", [account_id], |r| r.get(0))
        .optional()?;
    let filter_key = conn
        .query_row("SELECT secret FROM opening_record_filter_key WHERE account_id = ?1", [account_id], |r| r.get(0))
        .optional()?;
    Ok((filter, filter_key))
}

fn usable_filter_state(filter: Option<Vec<u8>>, filter_key: Option<Vec<u8>>) -> Option<(Vec<u8>, Vec<u8>)> {
    let filter = filter.filter(|bits| bits.len() == EVICTED_FILTER_BYTES)?;
    let filter_key = filter_key.filter(|secret| secret.len() == EVICTED_FILTER_KEY_LEN)?;
    Some((filter, filter_key))
}

fn evicted_pair(record_key: &str, aster_id: &str) -> String {
    format!("{}\n{}", record_key, aster_id)
}

fn opening_history_unknown(
    conn: &Connection,
    account_id: &str,
    record_key: &str,
    aster_id: &str,
) -> rusqlite::Result<bool> {
    let settled: Option<i64> = conn
        .query_row("SELECT settled_at FROM opening_record_settled WHERE account_id = ?1", [account_id], |r| r.get(0))
        .optional()?;
    if settled.is_none() {
        return Ok(true);
    }
    let (filter, filter_key) = evicted_filter_state(conn, account_id)?;
    if filter.is_none() && filter_key.is_none() {
        return Ok(false);
    }
    let Some((filter, filter_key)) = usable_filter_state(filter, filter_key) else {
        return Ok(true);
    };
    if !evicted_filter_has(&filter_key, &filter, record_key) {
        return Ok(false);
    }
    Ok(evicted_filter_saturated(&filter)
        || !evicted_filter_has(&filter_key, &filter, &evicted_pair(record_key, aster_id)))
}

pub struct Database {
    conn: Mutex<Connection>,
    path: PathBuf,
    pub(crate) app_password_cache: crate::auth::app_passwords::VerifyCache,
    pub(crate) tag_lock: tokio::sync::Mutex<()>,
    pub(crate) sending_lock: tokio::sync::Mutex<()>,
    pub(crate) tag_writes: std::sync::atomic::AtomicU64,
    clears: std::sync::atomic::AtomicU64,
    append_pins: Mutex<HashMap<String, AppendPin>>,
    append_pin_sweep_len: std::sync::atomic::AtomicUsize,
    sync_passes: Mutex<Vec<std::time::Instant>>,
    append_pins_dropped_until: Mutex<Option<std::time::Instant>>,
    flag_pins: Mutex<HashMap<String, std::time::Instant>>,
    aster_sender_scope: Mutex<Option<crate::crypto::internal_send::AsterSenderScope>>,
}

struct AppendPin {
    folder: String,
    at: std::time::Instant,
}

const APPEND_PIN_TTL: std::time::Duration = std::time::Duration::from_secs(30 * 60);
const APPEND_PIN_SWEEP_LEN: usize = 512;
const STUCK_SYNC_PASS_AFTER: std::time::Duration = std::time::Duration::from_secs(60 * 60);

fn sweep_append_pins(
    pins: &mut HashMap<String, AppendPin>,
    now: std::time::Instant,
    sync_passes: &[std::time::Instant],
) -> Option<std::time::Instant> {
    let oldest_live_pass = sync_passes
        .iter()
        .filter(|started| now.saturating_duration_since(**started) < STUCK_SYNC_PASS_AFTER)
        .min()
        .copied();
    let mut dropped_until = None;
    pins.retain(|_, pin| {
        let keep = now.duration_since(pin.at) < APPEND_PIN_TTL
            || oldest_live_pass.is_some_and(|started| pin.at >= started);
        if !keep {
            dropped_until = dropped_until.max(Some(pin.at));
        }
        keep
    });
    dropped_until
}

pub(crate) struct SyncPassGuard<'a> {
    db: &'a Database,
    started: std::time::Instant,
}

impl SyncPassGuard<'_> {
    pub(crate) fn started(&self) -> std::time::Instant {
        self.started
    }
}

impl Drop for SyncPassGuard<'_> {
    fn drop(&mut self) {
        let mut passes = self.db.sync_passes.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(i) = passes.iter().position(|started| *started == self.started) {
            passes.swap_remove(i);
        }
    }
}

impl Database {
    pub fn open(data_dir: &Path) -> Result<Self, String> {
        let mut key = get_or_create_db_key()?;
        let result = Self::open_with_key(data_dir, &key);
        key.zeroize();
        result
    }

    pub fn open_with_key(data_dir: &Path, key: &[u8; 32]) -> Result<Self, String> {
        let db_path = data_dir.join("bridge.db");
        let conn = open_keyed(&db_path, key)?;
        let conn = match Self::prepare_schema(&conn) {
            Ok(()) => conn,
            Err(e) => {
                drop(conn);
                if is_transient_db_error(&e) {
                    return Err(format!(
                        "could not prepare the database (it was left untouched): {}",
                        e
                    ));
                }
                quarantine_incompatible_db(&db_path, &e)?;
                let fresh = open_keyed(&db_path, key)?;
                Self::prepare_schema(&fresh)?;
                fresh
            }
        };

        restrict_db_file_permissions(&db_path);

        Ok(Self {
            conn: Mutex::new(conn),
            path: db_path,
            app_password_cache: Default::default(),
            tag_lock: tokio::sync::Mutex::new(()),
            sending_lock: tokio::sync::Mutex::new(()),
            tag_writes: std::sync::atomic::AtomicU64::new(0),
            clears: std::sync::atomic::AtomicU64::new(0),
            append_pins: Mutex::new(HashMap::new()),
            append_pin_sweep_len: std::sync::atomic::AtomicUsize::new(APPEND_PIN_SWEEP_LEN),
            sync_passes: Mutex::new(Vec::new()),
            append_pins_dropped_until: Mutex::new(None),
            flag_pins: Mutex::new(HashMap::new()),
            aster_sender_scope: Mutex::new(None),
        })
    }

    fn prepare_schema(conn: &Connection) -> Result<(), String> {
        conn.busy_timeout(std::time::Duration::from_secs(5))
            .map_err(|e| e.to_string())?;
        let journal_mode: String = conn
            .pragma_update_and_check(None, "journal_mode", "WAL", |r| r.get(0))
            .map_err(|e| e.to_string())?;
        if journal_mode.eq_ignore_ascii_case("wal") {
            conn.pragma_update(None, "synchronous", "NORMAL")
                .map_err(|e| e.to_string())?;
        }
        conn.pragma_update(None, "cache_size", -65536)
            .map_err(|e| e.to_string())?;
        conn.pragma_update(None, "foreign_keys", "ON")
            .map_err(|e| e.to_string())?;
        conn.pragma_update(None, "secure_delete", "ON")
            .map_err(|e| e.to_string())?;

        conn.execute_batch(
            "
            CREATE TABLE IF NOT EXISTS uid_map (
                aster_id TEXT NOT NULL,
                folder TEXT NOT NULL,
                imap_uid INTEGER NOT NULL,
                PRIMARY KEY (aster_id, folder)
            );

            CREATE TABLE IF NOT EXISTS message_keywords (
                aster_id TEXT NOT NULL,
                keyword TEXT NOT NULL COLLATE NOCASE,
                PRIMARY KEY (aster_id, keyword)
            );

            CREATE TABLE IF NOT EXISTS message_cache (
                aster_id TEXT PRIMARY KEY,
                folder TEXT NOT NULL,
                subject TEXT,
                sender TEXT,
                recipients TEXT,
                date TEXT,
                flags INTEGER NOT NULL DEFAULT 0,
                size INTEGER NOT NULL DEFAULT 0,
                body_cached INTEGER NOT NULL DEFAULT 0,
                body_text TEXT,
                raw_headers TEXT,
                created_at TEXT NOT NULL DEFAULT (datetime('now'))
            );

            CREATE TABLE IF NOT EXISTS app_passwords (
                id TEXT PRIMARY KEY,
                label TEXT NOT NULL,
                hash TEXT NOT NULL,
                created_at TEXT NOT NULL DEFAULT (datetime('now'))
            );

            CREATE TABLE IF NOT EXISTS sync_state (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_message_cache_folder ON message_cache(folder);
            CREATE INDEX IF NOT EXISTS idx_uid_map_folder_uid ON uid_map(folder, imap_uid);

            CREATE TABLE IF NOT EXISTS jmap_mailbox (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                parent_id TEXT,
                role TEXT,
                sort_order INTEGER NOT NULL DEFAULT 0,
                folder_label TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS jmap_state (
                type TEXT PRIMARY KEY,
                counter INTEGER NOT NULL DEFAULT 0
            );

            CREATE TABLE IF NOT EXISTS jmap_change_log (
                seq INTEGER PRIMARY KEY AUTOINCREMENT,
                type TEXT NOT NULL,
                state INTEGER NOT NULL,
                object_id TEXT NOT NULL,
                op TEXT NOT NULL CHECK(op IN ('created','updated','destroyed')),
                ts INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_jmap_change_log_type_state ON jmap_change_log(type, state);

            CREATE TABLE IF NOT EXISTS jmap_blob (
                blob_id TEXT PRIMARY KEY,
                data BLOB NOT NULL,
                content_type TEXT,
                size INTEGER NOT NULL,
                created_ts INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS jmap_submission (
                id TEXT PRIMARY KEY,
                email_id TEXT NOT NULL,
                thread_id TEXT NOT NULL,
                identity_id TEXT NOT NULL,
                envelope TEXT NOT NULL,
                send_at TEXT NOT NULL,
                undo_status TEXT NOT NULL
            );
            ",
        )
        .map_err(|e| e.to_string())?;

        let _ = conn.execute(
            "ALTER TABLE message_cache ADD COLUMN thread_id TEXT",
            [],
        );
        let _ = conn.execute(
            "ALTER TABLE message_cache ADD COLUMN message_id TEXT",
            [],
        );
        let _ = conn.execute(
            "ALTER TABLE app_passwords ADD COLUMN last_used_at INTEGER",
            [],
        );
        let _ = conn.execute(
            "ALTER TABLE app_passwords ADD COLUMN last_client TEXT",
            [],
        );
        let _ = conn.execute(
            "ALTER TABLE app_passwords ADD COLUMN use_count INTEGER NOT NULL DEFAULT 0",
            [],
        );
        conn.execute_batch(
            "CREATE INDEX IF NOT EXISTS idx_message_cache_thread_id ON message_cache(thread_id);
             CREATE INDEX IF NOT EXISTS idx_message_cache_message_id ON message_cache(message_id);
             CREATE TABLE IF NOT EXISTS message_thread_key (
                 msg_key TEXT NOT NULL,
                 aster_id TEXT NOT NULL,
                 PRIMARY KEY (msg_key, aster_id)
             ) WITHOUT ROWID;
             CREATE INDEX IF NOT EXISTS idx_message_thread_key_aster_id ON message_thread_key(aster_id);
             CREATE TRIGGER IF NOT EXISTS message_cache_thread_key_ad AFTER DELETE ON message_cache BEGIN
                 DELETE FROM message_thread_key WHERE aster_id = OLD.aster_id;
             END;
             CREATE INDEX IF NOT EXISTS idx_message_cache_folder_date ON message_cache(folder, date DESC);
             CREATE INDEX IF NOT EXISTS idx_jmap_change_log_type_seq ON jmap_change_log(type, seq DESC);
             CREATE INDEX IF NOT EXISTS idx_jmap_blob_created_ts ON jmap_blob(created_ts);
             CREATE UNIQUE INDEX IF NOT EXISTS idx_app_passwords_label ON app_passwords(label);",
        ).map_err(|e| e.to_string())?;
        if !table_columns(conn, "message_thread_key")?.iter().any(|name| name == "learned") {
            conn.execute(
                "ALTER TABLE message_thread_key ADD COLUMN learned INTEGER NOT NULL DEFAULT 0",
                [],
            ).map_err(|e| e.to_string())?;
        }

        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS custom_folder (
                label_token TEXT PRIMARY KEY,
                server_id TEXT NOT NULL,
                name TEXT NOT NULL,
                parent_token TEXT,
                sort_order INTEGER NOT NULL DEFAULT 0,
                created_at TEXT
             );",
        ).map_err(|e| e.to_string())?;

        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS custom_tag (
                tag_token TEXT PRIMARY KEY,
                server_id TEXT NOT NULL,
                name TEXT NOT NULL,
                keyword TEXT COLLATE NOCASE
             );
             CREATE TABLE IF NOT EXISTS message_tag (
                aster_id TEXT NOT NULL,
                tag_token TEXT NOT NULL,
                PRIMARY KEY (aster_id, tag_token)
             );
             CREATE INDEX IF NOT EXISTS idx_message_tag_token ON message_tag(tag_token);
             CREATE TABLE IF NOT EXISTS custom_tag_alias (
                keyword TEXT PRIMARY KEY COLLATE NOCASE,
                tag_token TEXT NOT NULL
             );
             CREATE INDEX IF NOT EXISTS idx_custom_tag_alias_token ON custom_tag_alias(tag_token);
             CREATE TABLE IF NOT EXISTS builtin_tag_slot (
                slot INTEGER PRIMARY KEY,
                tag_token TEXT
             );",
        ).map_err(|e| e.to_string())?;
        let _ = conn.execute(
            "ALTER TABLE custom_tag ADD COLUMN position INTEGER NOT NULL DEFAULT 0",
            [],
        );
        rebuild_tag_aliases(conn).map_err(|e| e.to_string())?;

        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS envelope_nonces (
                aster_id TEXT PRIMARY KEY,
                nonce TEXT NOT NULL,
                first_seen INTEGER NOT NULL
             );
             CREATE TABLE IF NOT EXISTS envelope_nonce_superseded (
                aster_id TEXT NOT NULL,
                nonce TEXT NOT NULL,
                PRIMARY KEY (aster_id, nonce)
             );",
        ).map_err(|e| e.to_string())?;

        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS recipient_key_pin (
                pin_id TEXT PRIMARY KEY,
                identity_fingerprint TEXT NOT NULL,
                owner_fingerprint TEXT NOT NULL,
                pq_seen INTEGER NOT NULL DEFAULT 0,
                flagged INTEGER NOT NULL DEFAULT 0,
                updated_at INTEGER NOT NULL
             );",
        ).map_err(|e| e.to_string())?;
        let _ = conn.execute(
            "ALTER TABLE recipient_key_pin ADD COLUMN pq_fingerprint TEXT NOT NULL DEFAULT ''",
            [],
        );
        let _ = conn.execute(
            "ALTER TABLE recipient_key_pin ADD COLUMN transcript_bound INTEGER NOT NULL DEFAULT 0",
            [],
        );
        let _ = conn.execute(
            "ALTER TABLE recipient_key_pin ADD COLUMN binding_epoch INTEGER NOT NULL DEFAULT 0",
            [],
        );
        let _ = conn.execute(
            "ALTER TABLE recipient_key_pin ADD COLUMN binding_fingerprint TEXT NOT NULL DEFAULT ''",
            [],
        );
        let _ = conn.execute(
            "ALTER TABLE recipient_key_pin ADD COLUMN hosted INTEGER NOT NULL DEFAULT 0",
            [],
        );
        let _ = conn.execute(
            "ALTER TABLE recipient_key_pin ADD COLUMN address_rooted INTEGER NOT NULL DEFAULT 0",
            [],
        );
        let _ = conn.execute(
            "ALTER TABLE recipient_key_pin ADD COLUMN signature_level INTEGER NOT NULL DEFAULT 0",
            [],
        );
        let _ = conn.execute(
            "ALTER TABLE recipient_key_pin ADD COLUMN x3dh_floor INTEGER NOT NULL DEFAULT 0",
            [],
        );
        let _ = conn.execute(
            "ALTER TABLE recipient_key_pin ADD COLUMN root_evidence INTEGER NOT NULL DEFAULT 0",
            [],
        );
        let _ = conn.execute(
            "ALTER TABLE recipient_key_pin ADD COLUMN unverified_notice INTEGER NOT NULL DEFAULT 0",
            [],
        );
        let _ = conn.execute(
            "ALTER TABLE recipient_key_pin ADD COLUMN opk_seen INTEGER NOT NULL DEFAULT 0",
            [],
        );
        let _ = conn.execute(
            "ALTER TABLE recipient_key_pin ADD COLUMN opk_grace_at INTEGER NOT NULL DEFAULT 0",
            [],
        );
        let _ = conn.execute(
            "ALTER TABLE recipient_key_pin ADD COLUMN retired_fingerprints TEXT NOT NULL DEFAULT ''",
            [],
        );
        let _ = conn.execute(
            "ALTER TABLE recipient_key_pin ADD COLUMN pending_identity TEXT NOT NULL DEFAULT ''",
            [],
        );
        let _ = conn.execute(
            "ALTER TABLE recipient_key_pin ADD COLUMN first_account_key TEXT NOT NULL DEFAULT ''",
            [],
        );
        let _ = conn.execute(
            "ALTER TABLE recipient_key_pin ADD COLUMN owner_origin INTEGER NOT NULL DEFAULT 0",
            [],
        );
        if conn
            .execute(
                "ALTER TABLE recipient_key_pin ADD COLUMN owner_saved_at INTEGER NOT NULL DEFAULT 0",
                [],
            )
            .is_ok()
        {
            conn.execute("UPDATE recipient_key_pin SET owner_saved_at = updated_at", [])
                .map_err(|e| e.to_string())?;
        }

        let opening_columns: i64 = conn
            .query_row(
                "SELECT count(*) FROM pragma_table_info('opened_bootstrap') WHERE name IN ('account_id', 'unrecorded')",
                [],
                |r| r.get(0),
            )
            .map_err(|e| e.to_string())?;
        let opening_table: i64 = conn
            .query_row(
                "SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name = 'opened_bootstrap'",
                [],
                |r| r.get(0),
            )
            .map_err(|e| e.to_string())?;
        if opening_table > 0 && opening_columns < 2 {
            conn.execute_batch("DROP TABLE opened_bootstrap;").map_err(|e| e.to_string())?;
        }
        conn.execute_batch("DROP TABLE IF EXISTS opening_record_reset;").map_err(|e| e.to_string())?;

        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS system_message (
                aster_id TEXT PRIMARY KEY
             );
             CREATE TABLE IF NOT EXISTS attachment_note_recheck (
                aster_id TEXT PRIMARY KEY
             );
             CREATE TABLE IF NOT EXISTS server_echo (
                aster_id TEXT PRIMARY KEY,
                message_id TEXT NOT NULL,
                subject TEXT,
                recipients TEXT,
                sent_at TEXT,
                adopted_to TEXT
             );
             CREATE TABLE IF NOT EXISTS account_bound_floor (
                pin_id TEXT NOT NULL,
                address TEXT NOT NULL,
                floor_at INTEGER NOT NULL,
                PRIMARY KEY (pin_id, address)
             );
             CREATE TABLE IF NOT EXISTS sender_key_check (
                check_order INTEGER PRIMARY KEY,
                account_id TEXT NOT NULL,
                aster_id TEXT NOT NULL,
                UNIQUE (account_id, aster_id)
             );
             CREATE TABLE IF NOT EXISTS account_unbound_opening (
                pin_id TEXT NOT NULL,
                address TEXT NOT NULL,
                aster_id TEXT NOT NULL,
                received_at INTEGER NOT NULL,
                PRIMARY KEY (pin_id, address, aster_id)
             );
             CREATE TABLE IF NOT EXISTS opened_bootstrap (
                account_id TEXT NOT NULL,
                record_key TEXT NOT NULL,
                aster_id TEXT NOT NULL,
                unrecorded INTEGER NOT NULL DEFAULT 0,
                first_seen INTEGER NOT NULL,
                PRIMARY KEY (account_id, record_key)
             );
             CREATE TABLE IF NOT EXISTS message_copy_format (
                account_id TEXT NOT NULL,
                item_digest BLOB NOT NULL,
                PRIMARY KEY (account_id, item_digest)
             ) WITHOUT ROWID;
             CREATE TABLE IF NOT EXISTS opened_recovery_copy (
                account_id TEXT NOT NULL,
                record_key BLOB NOT NULL,
                aster_id TEXT NOT NULL,
                PRIMARY KEY (account_id, record_key)
             );
             CREATE INDEX IF NOT EXISTS recovery_copy_account ON opened_recovery_copy(account_id);
             CREATE TABLE IF NOT EXISTS lane_sender_record (
                account_id TEXT NOT NULL,
                sender TEXT NOT NULL,
                record TEXT NOT NULL,
                PRIMARY KEY (account_id, sender)
             ) WITHOUT ROWID;
             CREATE TABLE IF NOT EXISTS opening_record_settled (
                account_id TEXT PRIMARY KEY,
                settled_at INTEGER NOT NULL
             );
             CREATE TABLE IF NOT EXISTS opening_record_evicted (
                account_id TEXT PRIMARY KEY,
                bits BLOB NOT NULL
             );
             CREATE TABLE IF NOT EXISTS opening_record_filter_key (
                account_id TEXT PRIMARY KEY,
                secret BLOB NOT NULL
             );",
        ).map_err(|e| e.to_string())?;

        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS message_attachment (
                aster_id TEXT NOT NULL,
                seq INTEGER NOT NULL,
                name TEXT NOT NULL,
                content_type TEXT NOT NULL,
                content_id TEXT,
                is_inline INTEGER NOT NULL DEFAULT 0,
                size INTEGER NOT NULL,
                data BLOB NOT NULL,
                PRIMARY KEY (aster_id, seq)
             );",
        ).map_err(|e| e.to_string())?;
        let _ = conn.execute(
            "ALTER TABLE message_cache ADD COLUMN attachments_state INTEGER NOT NULL DEFAULT 0",
            [],
        );
        let _ = conn.execute(
            "ALTER TABLE message_cache ADD COLUMN attachment_attempts INTEGER NOT NULL DEFAULT 0",
            [],
        );
        conn.execute_batch(
            "CREATE INDEX IF NOT EXISTS idx_message_cache_folder_meta ON message_cache(
                folder, aster_id, subject, sender, recipients, date, size, flags, raw_headers, thread_id, attachments_state
             );",
        ).map_err(|e| e.to_string())?;
        conn.execute_batch(
            "CREATE INDEX IF NOT EXISTS idx_message_cache_attachments_state ON message_cache(attachments_state);
             UPDATE message_cache SET attachments_state = 1
              WHERE attachments_state = 0 AND raw_headers LIKE '%\"attachments\":[{%';",
        ).map_err(|e| e.to_string())?;

        conn.execute_batch(&format!(
            "DROP INDEX IF EXISTS idx_message_cache_sealed;
             CREATE INDEX IF NOT EXISTS idx_message_cache_sealed_bodies ON message_cache(created_at)
              WHERE {};
             CREATE INDEX IF NOT EXISTS idx_message_cache_bundle ON message_cache(created_at)
              WHERE {};",
            sealed_body_predicate(),
            body_starts_with_predicate(crate::crypto::ratchet_recovery::SUBJECT_BUNDLE_MARKER),
        )).map_err(|e| e.to_string())?;

        conn.execute_batch(OUTBOX_TABLE_SQL).map_err(|e| e.to_string())?;
        repair_outbox_table(conn)?;
        conn.execute_batch(history::HISTORY_SCHEMA_SQL).map_err(|e| e.to_string())?;
        conn.execute_batch(
            "CREATE INDEX IF NOT EXISTS idx_outbox_status_queued ON outbox(status, queued_at);",
        ).map_err(|e| e.to_string())?;
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS pending_flag_push (
                aster_id TEXT NOT NULL,
                bit INTEGER NOT NULL,
                value INTEGER NOT NULL,
                attempts INTEGER NOT NULL DEFAULT 0,
                queued_at INTEGER NOT NULL,
                PRIMARY KEY (aster_id, bit)
             );",
        ).map_err(|e| e.to_string())?;
        conn.execute_batch(crate::mcp::SCHEMA_SQL).map_err(|e| e.to_string())?;
        let _ = conn.execute("ALTER TABLE mcp_activity ADD COLUMN answered_in TEXT", []);
        let _ = conn.execute("ALTER TABLE mcp_activity ADD COLUMN covers_burst INTEGER NOT NULL DEFAULT 0", []);
        let _ = conn.execute("ALTER TABLE mcp_scheduled ADD COLUMN accepted_blocks TEXT", []);
        let _ = conn.execute("ALTER TABLE mcp_scheduled ADD COLUMN covers_next INTEGER NOT NULL DEFAULT 0", []);

        conn.execute_batch(
            "CREATE VIRTUAL TABLE IF NOT EXISTS message_fts USING fts5(
                aster_id UNINDEXED,
                subject,
                sender,
                recipients,
                body_text,
                tokenize = 'unicode61 remove_diacritics 2'
            );",
        ).map_err(|e| e.to_string())?;

        let update_trigger: Option<String> = conn
            .query_row(
                "SELECT sql FROM sqlite_master WHERE type = 'trigger' AND name = 'message_cache_au'",
                [],
                |r| r.get(0),
            )
            .ok();
        if update_trigger.is_some_and(|sql| !sql.contains("UPDATE OF")) {
            let tx = conn.unchecked_transaction().map_err(|e| e.to_string())?;
            tx.execute_batch(
                "DROP TRIGGER IF EXISTS message_cache_ai;
                 DROP TRIGGER IF EXISTS message_cache_ad;
                 DROP TRIGGER IF EXISTS message_cache_au;
                 DELETE FROM message_fts;",
            ).map_err(|e| format!("FTS migration failed: {}", e))?;
            tx.commit().map_err(|e| e.to_string())?;
        }

        conn.execute_batch(
            "CREATE TRIGGER IF NOT EXISTS message_cache_ai AFTER INSERT ON message_cache BEGIN
                INSERT INTO message_fts(rowid, aster_id, subject, sender, recipients, body_text)
                VALUES (NEW.rowid, NEW.aster_id, COALESCE(NEW.subject,''), COALESCE(NEW.sender,''),
                        COALESCE(NEW.recipients,''), COALESCE(NEW.body_text,''));
            END;

            CREATE TRIGGER IF NOT EXISTS message_cache_ad AFTER DELETE ON message_cache BEGIN
                DELETE FROM message_fts WHERE rowid = OLD.rowid;
            END;

            CREATE TRIGGER IF NOT EXISTS message_cache_au
            AFTER UPDATE OF subject, sender, recipients, body_text ON message_cache
            WHEN OLD.subject IS NOT NEW.subject OR OLD.sender IS NOT NEW.sender
              OR OLD.recipients IS NOT NEW.recipients OR OLD.body_text IS NOT NEW.body_text
            BEGIN
                DELETE FROM message_fts WHERE rowid = OLD.rowid;
                INSERT INTO message_fts(rowid, aster_id, subject, sender, recipients, body_text)
                VALUES (NEW.rowid, NEW.aster_id, COALESCE(NEW.subject,''), COALESCE(NEW.sender,''),
                        COALESCE(NEW.recipients,''), COALESCE(NEW.body_text,''));
            END;",
        ).map_err(|e| e.to_string())?;

        let fts_count: i64 = conn
            .query_row("SELECT COUNT(*) FROM message_fts", [], |r| r.get(0))
            .unwrap_or(0);
        let cache_count: i64 = conn
            .query_row("SELECT COUNT(*) FROM message_cache", [], |r| r.get(0))
            .unwrap_or(0);
        if fts_count == 0 && cache_count > 0 {
            conn.execute_batch(
                "INSERT INTO message_fts(rowid, aster_id, subject, sender, recipients, body_text)
                 SELECT rowid, aster_id, COALESCE(subject,''), COALESCE(sender,''),
                        COALESCE(recipients,''), COALESCE(body_text,'')
                 FROM message_cache;",
            ).map_err(|e| format!("FTS backfill failed: {}", e))?;
        }

        let schema_revision: i64 = conn
            .query_row("PRAGMA user_version", [], |r| r.get(0))
            .unwrap_or(0);
        if schema_revision < WIRE_SIZE_REVISION {
            conn.execute_batch(&format!(
                "BEGIN IMMEDIATE;
                 UPDATE message_cache
                 SET size = length(CAST(body_text AS BLOB))
                     + (length(body_text) - length(replace(body_text, char(10), '')))
                     + (length(body_text) - length(replace(body_text, char(13), '')))
                     - (length(body_text) - length(replace(body_text, char(13) || char(10), '')))
                 WHERE body_text IS NOT NULL
                   AND (instr(body_text, char(10)) > 0 OR instr(body_text, char(13)) > 0);
                 PRAGMA user_version = {};
                 COMMIT;",
                WIRE_SIZE_REVISION
            ))
            .map_err(|e| {
                let _ = conn.execute_batch("ROLLBACK");
                format!("message size repair failed: {}", e)
            })?;
        }
        if schema_revision < PIN_EVIDENCE_REVISION {
            conn.execute_batch(&format!(
                "BEGIN IMMEDIATE;
                 UPDATE recipient_key_pin SET root_evidence = {}
                 WHERE root_evidence = 0
                   AND identity_fingerprint != ''
                   AND (address_rooted = 0 OR binding_epoch > 0);
                 PRAGMA user_version = {};
                 COMMIT;",
                crate::crypto::recipient_trust::ROOT_EVIDENCE_SIGNED_BUNDLE,
                PIN_EVIDENCE_REVISION
            ))
            .map_err(|e| {
                let _ = conn.execute_batch("ROLLBACK");
                format!("recipient pin update failed: {}", e)
            })?;
        }
        if schema_revision < THREAD_KEY_REVISION {
            conn.execute_batch("BEGIN IMMEDIATE")
                .map_err(|e| format!("thread index failed: {}", e))?;
            let outcome = index_thread_keys_on(conn).and_then(|_| {
                conn.execute_batch(&format!("PRAGMA user_version = {}; COMMIT;", THREAD_KEY_REVISION))
            });
            if let Err(e) = outcome {
                let _ = conn.execute_batch("ROLLBACK");
                return Err(format!("thread index failed: {}", e));
            }
        }
        if schema_revision < NOTE_RECHECK_REVISION {
            conn.execute_batch(&format!(
                "BEGIN IMMEDIATE;
                 INSERT OR IGNORE INTO attachment_note_recheck (aster_id)
                 SELECT aster_id FROM message_cache WHERE attachments_state = {};
                 PRAGMA user_version = {};
                 COMMIT;",
                ATTACHMENTS_STORED, NOTE_RECHECK_REVISION
            ))
            .map_err(|e| format!("attachment note queue failed: {}", e))?;
        }

        verify_required_columns(conn)
    }

    pub fn mark_system_messages(&self, aster_ids: &[&str]) -> Result<(), String> {
        if aster_ids.is_empty() {
            return Ok(());
        }
        self.with_conn(|conn| {
            let mut stmt =
                conn.prepare("INSERT OR IGNORE INTO system_message (aster_id) VALUES (?1)")?;
            for aster_id in aster_ids {
                stmt.execute([aster_id])?;
            }
            Ok(())
        })
    }

    pub fn is_server_echo(&self, aster_id: &str) -> bool {
        self.with_conn(|conn| {
            conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM server_echo WHERE aster_id = ?1 AND adopted_to IS NOT NULL)",
                [aster_id],
                |r| r.get::<_, bool>(0),
            )
        })
        .unwrap_or(false)
    }

    pub fn forget_server_echo(&self, aster_id: &str) -> Result<(), String> {
        self.with_conn(|conn| {
            conn.execute("DELETE FROM server_echo WHERE aster_id = ?1", [aster_id])?;
            Ok(())
        })
    }

    pub fn note_server_echo(
        &self,
        aster_id: &str,
        message_id: &str,
        subject: Option<&str>,
        recipients: Option<&str>,
        sent_at: Option<&str>,
    ) -> Result<bool, String> {
        self.with_conn(|conn| {
            conn.execute(
                "INSERT OR IGNORE INTO server_echo (aster_id, message_id, subject, recipients, sent_at)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                rusqlite::params![aster_id, message_id, subject, recipients, sent_at],
            )?;
            let Some(echo) = SendFacts::new(subject, recipients, sent_at) else {
                return Ok(false);
            };
            let mut stmt = conn.prepare(
                "SELECT m.aster_id, m.subject, m.recipients, m.date FROM message_cache m
                 WHERE m.folder = 'sent'
                   AND NOT EXISTS (SELECT 1 FROM server_echo e WHERE e.adopted_to = m.aster_id)
                 ORDER BY m.date DESC LIMIT ?1",
            )?;
            let mut rows = stmt.query([ECHO_CANDIDATE_LIMIT])?;
            let mut best: Option<(i64, String)> = None;
            while let Some(row) = rows.next()? {
                let id: String = row.get(0)?;
                let subject: Option<String> = row.get(1)?;
                let recipients: Option<String> = row.get(2)?;
                let date: Option<String> = row.get(3)?;
                let Some(sent) = SendFacts::new(subject.as_deref(), recipients.as_deref(), date.as_deref()) else {
                    continue;
                };
                if let Some(gap) = echo.gap_to(&sent) {
                    if best.as_ref().is_none_or(|(held, _)| gap < *held) {
                        best = Some((gap, id));
                    }
                }
            }
            drop(rows);
            drop(stmt);
            match best {
                Some((_, sent_id)) => {
                    adopt_echo_on(conn, aster_id, message_id, &sent_id)?;
                    Ok(true)
                }
                None => Ok(false),
            }
        })
    }

    pub fn adopt_server_echo_for(&self, sent_aster_id: &str) -> Result<bool, String> {
        self.with_conn(|conn| {
            let row: Option<(Option<String>, Option<String>, Option<String>)> = conn
                .query_row(
                    "SELECT subject, recipients, date FROM message_cache
                     WHERE aster_id = ?1 AND folder = 'sent'
                       AND NOT EXISTS (SELECT 1 FROM server_echo e WHERE e.adopted_to = ?1)",
                    [sent_aster_id],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )
                .optional()?;
            let Some((subject, recipients, date)) = row else {
                return Ok(false);
            };
            let Some(sent) = SendFacts::new(subject.as_deref(), recipients.as_deref(), date.as_deref()) else {
                return Ok(false);
            };
            let mut stmt = conn.prepare(
                "SELECT aster_id, message_id, subject, recipients, sent_at FROM server_echo
                 WHERE adopted_to IS NULL
                   AND NOT EXISTS (SELECT 1 FROM message_cache m
                                   WHERE m.aster_id = server_echo.aster_id AND m.folder <> 'inbox')
                 ORDER BY rowid DESC LIMIT ?1",
            )?;
            let mut rows = stmt.query([ECHO_CANDIDATE_LIMIT])?;
            let mut best: Option<(i64, String, String)> = None;
            while let Some(row) = rows.next()? {
                let id: String = row.get(0)?;
                let message_id: String = row.get(1)?;
                let subject: Option<String> = row.get(2)?;
                let recipients: Option<String> = row.get(3)?;
                let sent_at: Option<String> = row.get(4)?;
                let Some(echo) = SendFacts::new(subject.as_deref(), recipients.as_deref(), sent_at.as_deref()) else {
                    continue;
                };
                if let Some(gap) = sent.gap_to(&echo) {
                    if best.as_ref().is_none_or(|(held, _, _)| gap < *held) {
                        best = Some((gap, id, message_id));
                    }
                }
            }
            drop(rows);
            drop(stmt);
            match best {
                Some((_, echo_id, message_id)) => {
                    adopt_echo_on(conn, &echo_id, &message_id, sent_aster_id)?;
                    Ok(true)
                }
                None => Ok(false),
            }
        })
    }

    pub fn is_system_message(&self, aster_id: &str) -> bool {
        self.with_conn(|conn| {
            conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM system_message WHERE aster_id = ?1)",
                [aster_id],
                |r| r.get::<_, bool>(0),
            )
        })
        .unwrap_or(false)
    }

    pub fn fts_search(&self, query: &str, limit: i64) -> Result<Vec<String>, String> {
        let q = sanitize_fts_query(query);
        if q.is_empty() {
            return Ok(Vec::new());
        }
        self.with_conn(|conn| {
            let mut stmt = conn.prepare(
                "SELECT message_fts.aster_id FROM message_fts
                 JOIN message_cache ON message_cache.aster_id = message_fts.aster_id
                 WHERE message_fts MATCH ?1
                 ORDER BY message_cache.date DESC
                 LIMIT ?2",
            )?;
            let rows = stmt
                .query_map(rusqlite::params![q, limit], |r| r.get::<_, String>(0))?
                .collect::<std::result::Result<Vec<_>, _>>()?;
            Ok(rows)
        })
    }

    pub fn fts_snippet(
        &self,
        aster_id: &str,
        query: &str,
    ) -> Result<Option<(Option<String>, Option<String>)>, String> {
        let q = sanitize_fts_query(query);
        if q.is_empty() {
            return Ok(None);
        }
        self.with_conn(|conn| {
            let row = conn
                .query_row(
                    "SELECT snippet(message_fts, 1, char(2), char(3), '…', 16) AS subj,
                            snippet(message_fts, 4, char(2), char(3), '…', 32) AS body
                     FROM message_fts
                     WHERE message_fts MATCH ?1 AND aster_id = ?2
                     LIMIT 1",
                    rusqlite::params![q, aster_id],
                    |r| Ok((r.get::<_, Option<String>>(0)?, r.get::<_, Option<String>>(1)?)),
                )
                .ok();
            Ok(row.map(|(subj, body)| (escape_fts_snippet(subj), escape_fts_snippet(body))))
        })
    }
}

const FTS_MARK_START: char = '\u{0002}';
const FTS_MARK_END: char = '\u{0003}';

pub struct WriteBatch<'c> {
    conn: &'c Connection,
}

impl WriteBatch<'_> {
    pub fn update_message_flags(&self, imap_uid: i64, folder: &str, new_flags: i64) -> Result<(), String> {
        update_message_flags_on(self.conn, imap_uid, folder, new_flags).map_err(|e| e.to_string())
    }

    pub fn set_message_keywords(&self, aster_id: &str, keywords: &[String]) -> Result<(), String> {
        self.conn
            .execute_batch("SAVEPOINT set_keywords")
            .map_err(|e| e.to_string())?;
        match set_message_keywords_on(self.conn, aster_id, keywords) {
            Ok(()) => self.conn.execute_batch("RELEASE set_keywords"),
            Err(e) => {
                let _ = self.conn.execute_batch("ROLLBACK TO set_keywords; RELEASE set_keywords");
                Err(e)
            }
        }
        .map_err(|e| e.to_string())
    }

    pub fn delete_message_by_uid(&self, uid: i64, folder: &str) -> Result<(), String> {
        delete_message_by_uid_on(self.conn, uid, folder).map_err(|e| e.to_string())
    }

    pub fn delete_message_by_aster_id(&self, aster_id: &str) -> Result<(), String> {
        delete_message_by_aster_id_on(self.conn, aster_id).map_err(|e| e.to_string())
    }

    #[allow(clippy::too_many_arguments)]
    pub fn upsert_cached_message(
        &self,
        aster_id: &str,
        folder: &str,
        subject: Option<&str>,
        sender: Option<&str>,
        recipients: Option<&str>,
        date: Option<&str>,
        size: i64,
        body_text: Option<&str>,
        raw_headers: Option<&str>,
    ) -> Result<bool, String> {
        upsert_cached_message_on(
            self.conn, aster_id, folder, subject, sender, recipients, date, size, body_text, raw_headers,
        )
        .map_err(|e| e.to_string())
    }

    pub fn remove_uid_mapping(&self, uid: i64, folder: &str) -> Result<(), String> {
        remove_uid_mapping_on(self.conn, uid, folder).map_err(|e| e.to_string())
    }

    pub fn assign_uid_if_missing(&self, folder: &str, aster_id: &str) -> Result<u32, String> {
        assign_uid_if_missing_on(self.conn, folder, aster_id).map_err(|e| e.to_string())
    }
}

fn evict_quietest_unbound_sender(conn: &Connection, pin_id: &str, address: &str) -> rusqlite::Result<Vec<String>> {
    let senders: i64 = conn.query_row(
        "SELECT COUNT(*) FROM (SELECT 1 FROM account_unbound_opening GROUP BY pin_id, address)",
        [],
        |r| r.get(0),
    )?;
    if senders <= ACCOUNT_UNBOUND_SENDERS_KEPT as i64 {
        return Ok(Vec::new());
    }
    let victim: Option<(String, String)> = conn
        .query_row(
            "SELECT pin_id, address FROM account_unbound_opening
             WHERE NOT (pin_id = ?1 AND address = ?2)
             GROUP BY pin_id, address
             ORDER BY MAX(received_at) ASC, pin_id ASC, address ASC LIMIT 1",
            rusqlite::params![pin_id, address],
            |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)),
        )
        .optional()?;
    let Some((victim_pin, victim_address)) = victim else {
        return Ok(Vec::new());
    };
    let displaced = {
        let mut stmt = conn.prepare("SELECT aster_id FROM account_unbound_opening WHERE pin_id = ?1 AND address = ?2")?;
        let rows = stmt.query_map(rusqlite::params![victim_pin, victim_address], |r| r.get::<_, String>(0))?;
        rows.collect::<Result<Vec<String>, _>>()?
    };
    conn.execute(
        "DELETE FROM account_unbound_opening WHERE pin_id = ?1 AND address = ?2",
        rusqlite::params![victim_pin, victim_address],
    )?;
    Ok(displaced)
}

#[allow(clippy::too_many_arguments)]
fn upsert_cached_message_on(
    conn: &Connection,
    aster_id: &str,
    folder: &str,
    subject: Option<&str>,
    sender: Option<&str>,
    recipients: Option<&str>,
    date: Option<&str>,
    size: i64,
    body_text: Option<&str>,
    raw_headers: Option<&str>,
) -> rusqlite::Result<bool> {
    let subject = subject.map(strip_c0_controls);
    let sender = sender.map(strip_c0_controls);
    let recipients = recipients.map(strip_c0_controls);
    let body_text = body_text.map(strip_c0_controls);
    let size = body_text
        .as_ref()
        .map_or(size, |b| crate::message_render::crlf_normalized_len(b) as i64);
    conn.execute(
        "INSERT OR IGNORE INTO message_cache (aster_id, folder, subject, sender, recipients, date, size, body_cached, body_text, raw_headers)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
        rusqlite::params![
            aster_id,
            folder,
            subject,
            sender,
            recipients,
            date,
            size,
            body_text.is_some() as i32,
            body_text,
            raw_headers,
        ],
    )?;
    let was_inserted = conn.changes() > 0;
    if !was_inserted {
        let raw_headers = held_raw_headers(conn, aster_id, raw_headers)?;
        conn.execute(
            "UPDATE message_cache SET folder=?2, subject=?3, sender=?4, recipients=?5, date=?6, size=?7, raw_headers=?8 WHERE aster_id=?1",
            rusqlite::params![aster_id, folder, subject, sender, recipients, date, size, raw_headers],
        )?;
        if body_text.is_some() {
            conn.execute(
                "UPDATE message_cache SET body_cached=1, body_text=?2 WHERE aster_id=?1",
                rusqlite::params![aster_id, body_text],
            )?;
        }
    }
    let keys = refresh_thread_keys_on(conn, aster_id)?;
    if was_inserted {
        learn_reply_alias_on(
            conn,
            aster_id,
            folder,
            subject.as_deref(),
            sender.as_deref(),
            date,
            raw_headers,
        )?;
        let parent_thread = sent_reply_parent_thread_on(
            conn,
            aster_id,
            folder,
            subject.as_deref(),
            recipients.as_deref(),
            date,
            raw_headers,
        )?;
        place_in_thread_on(conn, aster_id, subject.as_deref(), &keys, parent_thread)?;
    }
    Ok(was_inserted)
}

const THREAD_CANDIDATE_LIMIT: i64 = 64;
const CHANGE_LOG_CAP: i64 = 10_000;
const CHANGE_LOG_PRUNE_EVERY: i64 = 256;

fn refresh_thread_keys_on(conn: &Connection, aster_id: &str) -> rusqlite::Result<Vec<String>> {
    let row: Option<(Option<String>, Option<String>)> = conn
        .query_row(
            "SELECT raw_headers, message_id FROM message_cache WHERE aster_id = ?1",
            [aster_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    let Some((raw_headers, message_id)) = row else {
        return Ok(Vec::new());
    };
    let keys = crate::threading::thread_keys_from_raw_headers(raw_headers.as_deref(), message_id.as_deref());
    store_thread_keys_on(conn, aster_id, &keys)?;
    Ok(keys)
}

fn store_thread_keys_on(conn: &Connection, aster_id: &str, keys: &[String]) -> rusqlite::Result<()> {
    if keys.is_empty() {
        return Ok(());
    }
    let mut stmt = conn.prepare("INSERT OR IGNORE INTO message_thread_key (msg_key, aster_id) VALUES (?1, ?2)")?;
    for key in keys {
        stmt.execute(rusqlite::params![key, aster_id])?;
    }
    Ok(())
}

const ECHO_WINDOW_SECONDS: i64 = 120;
const ECHO_CANDIDATE_LIMIT: i64 = 200;

struct SendFacts {
    subject: String,
    recipients: Vec<String>,
    at: chrono::DateTime<chrono::FixedOffset>,
}

impl SendFacts {
    fn new(subject: Option<&str>, recipients: Option<&str>, at: Option<&str>) -> Option<Self> {
        let subject = subject.unwrap_or("").trim().to_string();
        let mut recipients = crate::threading::addresses_in(recipients.unwrap_or(""));
        recipients.sort();
        recipients.dedup();
        let at = at.and_then(crate::imap::server::parse_datetime_lenient)?;
        if subject.is_empty() || recipients.is_empty() {
            return None;
        }
        Some(Self { subject, recipients, at })
    }

    fn gap_to(&self, other: &SendFacts) -> Option<i64> {
        if self.subject != other.subject || self.recipients != other.recipients {
            return None;
        }
        let gap = self.at.signed_duration_since(other.at).num_seconds().abs();
        (gap <= ECHO_WINDOW_SECONDS).then_some(gap)
    }
}

fn adopt_echo_on(conn: &Connection, echo_id: &str, message_id: &str, sent_id: &str) -> rusqlite::Result<()> {
    conn.execute(
        "UPDATE server_echo SET adopted_to = ?2 WHERE aster_id = ?1",
        rusqlite::params![echo_id, sent_id],
    )?;
    drop_listed_echo_on(conn, echo_id, sent_id)?;
    let Some(bare) = crate::smtp::reply_thread::message_ids(message_id).into_iter().next() else {
        return Ok(());
    };
    conn.execute(
        "UPDATE message_cache SET
             message_id = COALESCE(NULLIF(message_id, ''), ?2),
             raw_headers = CASE
                 WHEN raw_headers IS NOT NULL AND json_valid(raw_headers)
                      AND COALESCE(json_extract(raw_headers, '$.message_id'), '') = ''
                 THEN json_set(raw_headers, '$.message_id', ?3)
                 ELSE raw_headers END
         WHERE aster_id = ?1",
        rusqlite::params![sent_id, bare, format!("<{}>", bare)],
    )?;
    let keys = crate::threading::thread_keys(Some(message_id), None, None);
    store_thread_keys_on(conn, sent_id, &keys)?;
    record_jmap_changes_on(conn, "Email", &[sent_id], "updated")?;
    Ok(())
}

fn drop_listed_echo_on(conn: &Connection, echo_id: &str, sent_id: &str) -> rusqlite::Result<()> {
    if effective_thread_on(conn, echo_id)?.is_none() {
        return Ok(());
    }
    if let Some(thread) = effective_thread_on(conn, sent_id)?.filter(|thread| thread != echo_id) {
        let moved = conn.execute(
            "UPDATE message_cache SET thread_id = ?2 WHERE thread_id = ?1 AND aster_id <> ?1",
            rusqlite::params![echo_id, thread],
        )?;
        if moved > 0 {
            record_jmap_changes_on(conn, "Thread", &[thread.as_str()], "updated")?;
        }
    }
    delete_message_by_aster_id_on(conn, echo_id)?;
    record_jmap_changes_on(conn, "Email", &[echo_id], "destroyed")?;
    Ok(())
}

const ALIAS_WINDOW_DAYS: i64 = 30;
const ALIAS_CANDIDATE_LIMIT: i64 = 200;

fn learn_reply_alias_on(
    conn: &Connection,
    aster_id: &str,
    folder: &str,
    subject: Option<&str>,
    sender: Option<&str>,
    date: Option<&str>,
    raw_headers: Option<&str>,
) -> rusqlite::Result<()> {
    if matches!(folder.to_ascii_lowercase().as_str(), "sent" | "drafts") {
        return Ok(());
    }
    let Some(parent) = crate::threading::reply_parent_key(raw_headers) else {
        return Ok(());
    };
    let known: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM message_thread_key WHERE msg_key = ?1 AND aster_id != ?2)",
        rusqlite::params![parent, aster_id],
        |r| r.get(0),
    )?;
    if known {
        return Ok(());
    }
    let own_subject = crate::threading::base_subject(subject.unwrap_or(""));
    let senders = crate::threading::addresses_in(sender.unwrap_or(""));
    if own_subject.is_empty() || senders.is_empty() {
        return Ok(());
    }
    let Some(reply_at) = date.and_then(crate::imap::server::parse_datetime_lenient) else {
        return Ok(());
    };
    let mut stmt = conn.prepare(
        "SELECT m.aster_id, m.subject, m.recipients, m.date FROM message_cache m
         WHERE m.folder = 'sent' AND m.aster_id != ?1
           AND NOT EXISTS (SELECT 1 FROM message_thread_key k WHERE k.aster_id = m.aster_id AND k.learned = 1)
         ORDER BY m.date DESC LIMIT ?2",
    )?;
    let mut rows = stmt.query(rusqlite::params![aster_id, ALIAS_CANDIDATE_LIMIT])?;
    let mut best: Option<(chrono::DateTime<chrono::FixedOffset>, String)> = None;
    while let Some(row) = rows.next()? {
        let candidate: String = row.get(0)?;
        let candidate_subject: Option<String> = row.get(1)?;
        let recipients: Option<String> = row.get(2)?;
        let candidate_date: Option<String> = row.get(3)?;
        if crate::threading::base_subject(candidate_subject.as_deref().unwrap_or("")) != own_subject {
            continue;
        }
        let sent_to = crate::threading::addresses_in(recipients.as_deref().unwrap_or(""));
        if !senders.iter().any(|s| sent_to.contains(s)) {
            continue;
        }
        let Some(sent_at) = candidate_date.as_deref().and_then(crate::imap::server::parse_datetime_lenient) else {
            continue;
        };
        let age = reply_at.signed_duration_since(sent_at);
        if age < chrono::Duration::zero() || age > chrono::Duration::days(ALIAS_WINDOW_DAYS) {
            continue;
        }
        if best.as_ref().is_none_or(|(held, _)| sent_at > *held) {
            best = Some((sent_at, candidate));
        }
    }
    drop(rows);
    if let Some((_, candidate)) = best {
        conn.execute(
            "INSERT OR IGNORE INTO message_thread_key (msg_key, aster_id, learned) VALUES (?1, ?2, 1)",
            rusqlite::params![parent, candidate],
        )?;
    }
    Ok(())
}

fn matching_thread_on(
    conn: &Connection,
    aster_id: &str,
    subject: Option<&str>,
    keys: &[String],
) -> rusqlite::Result<Option<String>> {
    let own_subject = crate::threading::base_subject(subject.unwrap_or(""));
    let mut stmt = conn.prepare(
        "SELECT COALESCE(m.thread_id, m.aster_id), m.subject
         FROM message_thread_key k JOIN message_cache m ON m.aster_id = k.aster_id
         WHERE k.msg_key = ?1 AND k.aster_id != ?2 AND COALESCE(m.thread_id, m.aster_id) != ?4
         LIMIT ?3",
    )?;
    let own_thread = effective_thread_on(conn, aster_id)?.unwrap_or_else(|| aster_id.to_string());
    for key in keys {
        let mut rows = stmt.query(rusqlite::params![key, aster_id, THREAD_CANDIDATE_LIMIT, own_thread])?;
        while let Some(row) = rows.next()? {
            let candidate_subject: Option<String> = row.get(1)?;
            if crate::threading::base_subject(candidate_subject.as_deref().unwrap_or("")) == own_subject {
                return Ok(Some(row.get(0)?));
            }
        }
    }
    Ok(None)
}

fn sent_reply_parent_thread_on(
    conn: &Connection,
    aster_id: &str,
    folder: &str,
    subject: Option<&str>,
    recipients: Option<&str>,
    date: Option<&str>,
    raw_headers: Option<&str>,
) -> rusqlite::Result<Option<String>> {
    if !folder.eq_ignore_ascii_case("sent") || crate::threading::reply_parent_key(raw_headers).is_some() {
        return Ok(None);
    }
    let subject = subject.unwrap_or("");
    if !crate::threading::is_reply_subject(subject) {
        return Ok(None);
    }
    let own_subject = crate::threading::base_subject(subject);
    let mut sent_to = crate::threading::addresses_in(recipients.unwrap_or(""));
    sent_to.sort();
    sent_to.dedup();
    let Some(sent_at) = date.and_then(crate::imap::server::parse_datetime_lenient) else {
        return Ok(None);
    };
    if own_subject.is_empty() || sent_to.is_empty() || sent_to.len() > 8 {
        return Ok(None);
    }
    let mut stmt = conn.prepare(
        "SELECT m.subject, m.sender, m.date, COALESCE(m.thread_id, m.aster_id) FROM message_cache m
         WHERE m.folder NOT IN ('sent', 'drafts') AND m.aster_id != ?1 AND lower(m.sender) LIKE ?2
         ORDER BY m.date DESC LIMIT ?3",
    )?;
    let mut best: Option<(chrono::DateTime<chrono::FixedOffset>, String)> = None;
    for address in &sent_to {
        let mut rows = stmt.query(rusqlite::params![aster_id, format!("%{}%", address), ALIAS_CANDIDATE_LIMIT])?;
        while let Some(row) = rows.next()? {
            let candidate_subject: Option<String> = row.get(0)?;
            let candidate_sender: Option<String> = row.get(1)?;
            let candidate_date: Option<String> = row.get(2)?;
            let candidate_thread: String = row.get(3)?;
            if crate::threading::base_subject(candidate_subject.as_deref().unwrap_or("")) != own_subject {
                continue;
            }
            if !crate::threading::addresses_in(candidate_sender.as_deref().unwrap_or("")).contains(address) {
                continue;
            }
            let Some(at) = candidate_date.as_deref().and_then(crate::imap::server::parse_datetime_lenient) else {
                continue;
            };
            let age = sent_at.signed_duration_since(at);
            if age < chrono::Duration::zero() || age > chrono::Duration::days(ALIAS_WINDOW_DAYS) {
                continue;
            }
            if best.as_ref().is_none_or(|(held, _)| at > *held) {
                best = Some((at, candidate_thread));
            }
        }
    }
    Ok(best.map(|(_, thread)| thread))
}

fn place_in_thread_on(
    conn: &Connection,
    aster_id: &str,
    subject: Option<&str>,
    keys: &[String],
    parent_thread: Option<String>,
) -> rusqlite::Result<()> {
    match matching_thread_on(conn, aster_id, subject, keys)?.or(parent_thread) {
        Some(thread_id) => {
            conn.execute(
                "UPDATE message_cache SET thread_id = ?2 WHERE aster_id = ?1 AND thread_id IS NULL",
                rusqlite::params![aster_id, thread_id],
            )?;
            record_jmap_changes_on(conn, "Thread", &[thread_id.as_str()], "updated")?;
        }
        None => {
            record_jmap_changes_on(conn, "Thread", &[aster_id], "created")?;
        }
    }
    Ok(())
}

fn rejoin_thread_on(conn: &Connection, aster_id: &str, keys: &[String]) -> rusqlite::Result<()> {
    if keys.is_empty() {
        return Ok(());
    }
    let row: Option<(Option<String>, String)> = conn
        .query_row(
            "SELECT subject, COALESCE(thread_id, aster_id) FROM message_cache WHERE aster_id = ?1",
            [aster_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    let Some((subject, own_thread)) = row else {
        return Ok(());
    };
    let Some(target) = matching_thread_on(conn, aster_id, subject.as_deref(), keys)? else {
        return Ok(());
    };
    let moved = conn
        .prepare(
            "UPDATE message_cache SET thread_id = ?2 WHERE thread_id = ?1 OR (aster_id = ?1 AND thread_id IS NULL)
             RETURNING aster_id",
        )?
        .query_map(rusqlite::params![own_thread, target], |r| r.get::<_, String>(0))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let moved: Vec<&str> = moved.iter().map(String::as_str).collect();
    record_jmap_changes_on(conn, "Email", &moved, "updated")?;
    record_jmap_changes_on(conn, "Thread", &[own_thread.as_str()], "destroyed")?;
    record_jmap_changes_on(conn, "Thread", &[target.as_str()], "updated")?;
    Ok(())
}

fn effective_thread_on(conn: &Connection, aster_id: &str) -> rusqlite::Result<Option<String>> {
    conn.query_row(
        "SELECT COALESCE(thread_id, aster_id) FROM message_cache WHERE aster_id = ?1",
        [aster_id],
        |r| r.get(0),
    )
    .optional()
}

fn note_thread_shrunk_on(conn: &Connection, thread_id: &str) -> rusqlite::Result<()> {
    let remaining: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM message_cache WHERE thread_id = ?1)
             OR EXISTS(SELECT 1 FROM message_cache WHERE aster_id = ?1 AND thread_id IS NULL)",
        [thread_id],
        |r| r.get(0),
    )?;
    let op = if remaining { "updated" } else { "destroyed" };
    record_jmap_changes_on(conn, "Thread", &[thread_id], op)?;
    Ok(())
}

fn store_adopted_echo_keys_on(conn: &Connection) -> rusqlite::Result<()> {
    let adopted: Vec<(String, String)> = {
        let mut stmt = conn.prepare(
            "SELECT e.adopted_to, e.message_id FROM server_echo e
             JOIN message_cache m ON m.aster_id = e.adopted_to",
        )?;
        let mapped = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?;
        mapped.collect::<rusqlite::Result<Vec<_>>>()?
    };
    for (sent_id, message_id) in &adopted {
        let keys = crate::threading::thread_keys(Some(message_id), None, None);
        store_thread_keys_on(conn, sent_id, &keys)?;
    }
    Ok(())
}

fn regroup_threads_on(conn: &Connection) -> rusqlite::Result<usize> {
    type Row = (
        String,
        String,
        Option<String>,
        Option<String>,
        Option<String>,
        Option<String>,
        Option<String>,
        String,
    );
    let mut rows: Vec<Row> = {
        let mut stmt = conn.prepare(
            "SELECT aster_id, folder, subject, sender, recipients, date, raw_headers, COALESCE(thread_id, aster_id)
             FROM message_cache",
        )?;
        let mapped = stmt.query_map([], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?, r.get(7)?))
        })?;
        mapped.collect::<rusqlite::Result<Vec<Row>>>()?
    };
    let before: HashMap<String, String> = rows.iter().map(|row| (row.0.clone(), row.7.clone())).collect();
    let dated: HashMap<String, chrono::DateTime<chrono::FixedOffset>> = rows
        .iter()
        .filter_map(|row| {
            let at = row.5.as_deref().and_then(crate::imap::server::parse_datetime_lenient)?;
            Some((row.0.clone(), at))
        })
        .collect();
    rows.sort_by(|a, b| match (dated.get(&a.0), dated.get(&b.0)) {
        (Some(x), Some(y)) => x.cmp(y),
        (Some(_), None) => std::cmp::Ordering::Less,
        (None, Some(_)) => std::cmp::Ordering::Greater,
        (None, None) => std::cmp::Ordering::Equal,
    }
    .then_with(|| a.0.cmp(&b.0)));

    conn.execute("DELETE FROM message_thread_key", [])?;
    store_adopted_echo_keys_on(conn)?;
    conn.execute("UPDATE message_cache SET thread_id = NULL WHERE thread_id IS NOT NULL", [])?;
    for (aster_id, folder, subject, sender, recipients, date, raw_headers, _) in &rows {
        let keys = refresh_thread_keys_on(conn, aster_id)?;
        learn_reply_alias_on(
            conn,
            aster_id,
            folder,
            subject.as_deref(),
            sender.as_deref(),
            date.as_deref(),
            raw_headers.as_deref(),
        )?;
        let thread = match matching_thread_on(conn, aster_id, subject.as_deref(), &keys)? {
            Some(thread) => Some(thread),
            None => sent_reply_parent_thread_on(
                conn,
                aster_id,
                folder,
                subject.as_deref(),
                recipients.as_deref(),
                date.as_deref(),
                raw_headers.as_deref(),
            )?,
        };
        if let Some(thread_id) = thread {
            conn.execute(
                "UPDATE message_cache SET thread_id = ?2 WHERE aster_id = ?1 AND thread_id IS NULL",
                rusqlite::params![aster_id, thread_id],
            )?;
        }
    }

    let after: HashMap<String, String> = {
        let mut stmt = conn.prepare("SELECT aster_id, COALESCE(thread_id, aster_id) FROM message_cache")?;
        let mapped = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
        mapped.collect::<rusqlite::Result<HashMap<_, _>>>()?
    };
    let mut moved: Vec<&str> = Vec::new();
    let mut left: std::collections::BTreeSet<&str> = std::collections::BTreeSet::new();
    let mut joined: std::collections::BTreeSet<&str> = std::collections::BTreeSet::new();
    for (aster_id, was) in &before {
        if let Some(now) = after.get(aster_id).filter(|now| *now != was) {
            moved.push(aster_id);
            left.insert(was);
            joined.insert(now);
        }
    }
    if moved.is_empty() {
        return Ok(0);
    }
    moved.sort_unstable();
    let known: std::collections::HashSet<&str> = before.values().map(String::as_str).collect();
    record_jmap_changes_on(conn, "Email", &moved, "updated")?;
    for thread_id in left {
        note_thread_shrunk_on(conn, thread_id)?;
    }
    for thread_id in joined {
        let op = if known.contains(thread_id) { "updated" } else { "created" };
        record_jmap_changes_on(conn, "Thread", &[thread_id], op)?;
    }
    let state = record_jmap_changes_on(conn, "Mailbox", &[], "updated")?;
    log_mailbox_count_changes_on(conn, state)?;
    Ok(moved.len())
}

fn index_thread_keys_on(conn: &Connection) -> rusqlite::Result<usize> {
    let indexed: Vec<(String, Vec<String>)> = {
        let mut stmt = conn.prepare("SELECT aster_id, message_id, raw_headers FROM message_cache")?;
        let rows = stmt.query_map([], |r| {
            let aster_id: String = r.get(0)?;
            let message_id: Option<String> = r.get(1)?;
            let raw_headers: Option<String> = r.get(2)?;
            let keys =
                crate::threading::thread_keys_from_raw_headers(raw_headers.as_deref(), message_id.as_deref());
            Ok((aster_id, keys))
        })?;
        rows.collect::<rusqlite::Result<Vec<_>>>()?
    };
    let mut count = 0;
    for (aster_id, keys) in &indexed {
        if !keys.is_empty() {
            store_thread_keys_on(conn, aster_id, keys)?;
            count += 1;
        }
    }
    Ok(count)
}

const MAILBOX_COUNTS_KEY: &str = "jmap_mailbox_counts";
const JMAP_FLOOR_PREFIX: &str = "jmap_floor:";
const JMAP_STATE_TYPES: [&str; 5] = ["Email", "Mailbox", "Thread", "EmailSubmission", "Identity"];

fn mailbox_counts_on(conn: &Connection) -> rusqlite::Result<HashMap<String, [u32; 4]>> {
    let mut stmt = conn.prepare(
        "WITH keyed AS (
             SELECT folder, flags, COALESCE(thread_id, aster_id) AS k FROM message_cache
         ), unread AS (
             SELECT DISTINCT k FROM keyed WHERE (flags & 17) = 0
         )
         SELECT folder,
                COUNT(*),
                SUM(CASE WHEN (flags & 17) = 0 THEN 1 ELSE 0 END),
                COUNT(DISTINCT k),
                COUNT(DISTINCT CASE WHEN k IN (SELECT k FROM unread) THEN k END)
         FROM keyed GROUP BY folder",
    )?;
    let rows = stmt.query_map([], |r| {
        Ok((
            r.get::<_, String>(0)?,
            [
                r.get::<_, i64>(1)? as u32,
                r.get::<_, Option<i64>>(2)?.unwrap_or(0) as u32,
                r.get::<_, i64>(3)? as u32,
                r.get::<_, i64>(4)? as u32,
            ],
        ))
    })?;
    rows.collect()
}

fn log_mailbox_count_changes_on(conn: &Connection, state: i64) -> rusqlite::Result<()> {
    let current = mailbox_counts_on(conn)?;
    let previous: HashMap<String, [u32; 4]> = conn
        .query_row(
            "SELECT value FROM sync_state WHERE key = ?1",
            [MAILBOX_COUNTS_KEY],
            |r| r.get::<_, String>(0),
        )
        .ok()
        .and_then(|raw| serde_json::from_str(&raw).ok())
        .unwrap_or_default();
    if current == previous {
        return Ok(());
    }
    let mut ids: HashMap<String, String> = HashMap::new();
    {
        let mut stmt = conn.prepare("SELECT folder_label, id FROM jmap_mailbox")?;
        let rows = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
        for row in rows {
            let (label, id) = row?;
            ids.insert(label, id);
        }
        let mut stmt = conn.prepare("SELECT label_token FROM custom_folder")?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
        for token in rows {
            let token = token?;
            ids.insert(crate::folders::folder_label(&token), crate::folders::jmap_mailbox_id(&token));
        }
    }
    let mut changed: Vec<&String> = current
        .keys()
        .chain(previous.keys())
        .filter(|label| current.get(*label) != previous.get(*label))
        .collect();
    changed.sort();
    changed.dedup();
    use std::time::{SystemTime, UNIX_EPOCH};
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0) as i64;
    for label in changed {
        let Some(id) = ids.get(label) else { continue };
        conn.execute(
            "INSERT INTO jmap_change_log (type, state, object_id, op, ts) VALUES ('Mailbox', ?1, ?2, 'updated', ?3)",
            rusqlite::params![state, id, now],
        )?;
    }
    if let Ok(raw) = serde_json::to_string(&current) {
        conn.execute(
            "INSERT INTO sync_state (key, value) VALUES (?1, ?2)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            rusqlite::params![MAILBOX_COUNTS_KEY, raw],
        )?;
    }
    Ok(())
}

fn jmap_submission_from_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<JmapSubmissionRow> {
    Ok(JmapSubmissionRow {
        id: r.get(0)?,
        email_id: r.get(1)?,
        thread_id: r.get(2)?,
        identity_id: r.get(3)?,
        envelope: r.get(4)?,
        send_at: r.get(5)?,
        undo_status: r.get(6)?,
    })
}

const CHANGE_STATE_MAX_IDS: usize = 100;

fn record_jmap_changes_on(conn: &Connection, ty: &str, ids: &[&str], op: &str) -> rusqlite::Result<i64> {
    use std::time::{SystemTime, UNIX_EPOCH};
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0) as i64;
    let mut chunks: Vec<&[&str]> = ids.chunks(CHANGE_STATE_MAX_IDS).collect();
    if chunks.is_empty() {
        chunks.push(&[]);
    }
    let mut new_state = 0;
    for chunk in chunks {
        conn.execute(
            "INSERT INTO jmap_state (type, counter) VALUES (?1, 1)
             ON CONFLICT(type) DO UPDATE SET counter = counter + 1",
            [ty],
        )?;
        new_state = conn.query_row(
            "SELECT counter FROM jmap_state WHERE type = ?1",
            [ty],
            |r| r.get::<_, i64>(0),
        )?;
        for id in chunk {
            let _ = conn.execute(
                "INSERT INTO jmap_change_log (type, state, object_id, op, ts) VALUES (?1, ?2, ?3, ?4, ?5)",
                rusqlite::params![ty, new_state, id, op, now],
            );
        }
        if new_state % CHANGE_LOG_PRUNE_EVERY == 0 {
            let _ = conn.execute(
                "DELETE FROM jmap_change_log WHERE type = ?1 AND seq <= (
                    SELECT seq FROM jmap_change_log WHERE type = ?1 ORDER BY seq DESC LIMIT 1 OFFSET ?2
                 )",
                rusqlite::params![ty, CHANGE_LOG_CAP],
            );
        }
    }
    Ok(new_state)
}

fn update_message_flags_on(conn: &Connection, imap_uid: i64, folder: &str, new_flags: i64) -> rusqlite::Result<()> {
    let aster_id: Option<String> = conn
        .query_row(
            "SELECT aster_id FROM uid_map WHERE imap_uid = ?1 AND folder = ?2",
            rusqlite::params![imap_uid, folder],
            |r| r.get(0),
        )
        .ok();
    if let Some(id) = aster_id {
        conn.execute(
            "UPDATE message_cache SET flags = ?1 WHERE aster_id = ?2",
            rusqlite::params![new_flags, id],
        )?;
    }
    Ok(())
}

fn delete_message_by_uid_on(conn: &Connection, uid: i64, folder: &str) -> rusqlite::Result<()> {
    let aster_id: Option<String> = conn
        .query_row(
            "SELECT aster_id FROM uid_map WHERE imap_uid = ?1 AND folder = ?2",
            rusqlite::params![uid, folder],
            |r| r.get(0),
        )
        .ok();
    if let Some(id) = &aster_id {
        let thread = effective_thread_on(conn, id)?;
        conn.execute("DELETE FROM message_cache WHERE aster_id = ?1", [id])?;
        if let Some(thread) = thread {
            note_thread_shrunk_on(conn, &thread)?;
        }
        conn.execute("DELETE FROM message_attachment WHERE aster_id = ?1", [id])?;
        conn.execute(
            "DELETE FROM uid_map WHERE aster_id = ?1 AND folder = ?2",
            rusqlite::params![id, folder],
        )?;
        release_echo_of_on(conn, id)?;
    }
    Ok(())
}

fn release_echo_of_on(conn: &Connection, sent_id: &str) -> rusqlite::Result<()> {
    conn.execute("DELETE FROM server_echo WHERE adopted_to = ?1", [sent_id])?;
    Ok(())
}

fn remove_uid_mapping_on(conn: &Connection, uid: i64, folder: &str) -> rusqlite::Result<()> {
    conn.execute(
        "DELETE FROM uid_map WHERE imap_uid = ?1 AND folder = ?2",
        rusqlite::params![uid, folder],
    )?;
    Ok(())
}

fn delete_message_by_aster_id_on(conn: &Connection, aster_id: &str) -> rusqlite::Result<()> {
    let thread = effective_thread_on(conn, aster_id)?;
    conn.execute("DELETE FROM message_cache WHERE aster_id = ?1", [aster_id])?;
    if let Some(thread) = thread {
        note_thread_shrunk_on(conn, &thread)?;
    }
    conn.execute("DELETE FROM message_attachment WHERE aster_id = ?1", [aster_id])?;
    conn.execute("DELETE FROM uid_map WHERE aster_id = ?1", [aster_id])?;
    conn.execute("DELETE FROM listing_member WHERE aster_id = ?1", [aster_id])?;
    conn.execute("DELETE FROM history_prune_queue WHERE aster_id = ?1", [aster_id])?;
    conn.execute("DELETE FROM history_retry WHERE aster_id = ?1", [aster_id])?;
    release_echo_of_on(conn, aster_id)
}

fn assign_uid_if_missing_on(conn: &Connection, folder: &str, aster_id: &str) -> rusqlite::Result<u32> {
    if let Ok(uid) = conn.query_row(
        "SELECT imap_uid FROM uid_map WHERE aster_id = ?1 AND folder = ?2",
        rusqlite::params![aster_id, folder],
        |r| r.get::<_, i64>(0),
    ) {
        return Ok(uid as u32);
    }
    let key = format!("uidnext:{}", folder);
    let stored: i64 = conn
        .query_row(
            "SELECT value FROM sync_state WHERE key = ?1",
            rusqlite::params![key],
            |r| r.get::<_, String>(0),
        )
        .ok()
        .and_then(|s| s.parse::<i64>().ok())
        .unwrap_or(0);
    let existing_max: i64 = conn
        .query_row(
            "SELECT COALESCE(MAX(imap_uid), 0) FROM uid_map WHERE folder = ?1",
            rusqlite::params![folder],
            |r| r.get(0),
        )
        .unwrap_or(0);
    let next = stored.max(existing_max + 1).max(1);
    conn.execute(
        "INSERT INTO uid_map (aster_id, folder, imap_uid) VALUES (?1, ?2, ?3)",
        rusqlite::params![aster_id, folder, next],
    )?;
    conn.execute(
        "INSERT INTO sync_state (key, value) VALUES (?1, ?2)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        rusqlite::params![key, (next + 1).to_string()],
    )?;
    Ok(next as u32)
}

fn set_message_keywords_on(conn: &Connection, aster_id: &str, keywords: &[String]) -> rusqlite::Result<()> {
    conn.execute("DELETE FROM message_keywords WHERE aster_id = ?1", [aster_id])?;
    for keyword in keywords {
        conn.execute(
            "INSERT OR IGNORE INTO message_keywords (aster_id, keyword)
             SELECT ?1, ?2 WHERE NOT EXISTS (
                SELECT 1 FROM custom_tag WHERE keyword = ?2
             ) AND NOT EXISTS (
                SELECT 1 FROM custom_tag_alias WHERE keyword = ?2
             )",
            rusqlite::params![aster_id, keyword],
        )?;
    }
    Ok(())
}

fn custom_tags_on(conn: &Connection) -> rusqlite::Result<Vec<CustomTag>> {
    let mut stmt = conn.prepare(
        "SELECT tag_token, server_id, name, keyword, position FROM custom_tag ORDER BY tag_token",
    )?;
    let rows = stmt
        .query_map([], |r| {
            Ok(CustomTag {
                tag_token: r.get(0)?,
                server_id: r.get(1)?,
                name: r.get(2)?,
                keyword: r.get(3)?,
                position: r.get(4)?,
            })
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows)
}

fn tag_slot_overrides_on(conn: &Connection) -> rusqlite::Result<HashMap<usize, crate::tags::SlotOverride>> {
    let mut stmt = conn.prepare("SELECT slot, tag_token FROM builtin_tag_slot")?;
    let rows = stmt
        .query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, Option<String>>(1)?)))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows
        .into_iter()
        .filter_map(|(slot, token)| {
            let slot = usize::try_from(slot).ok()?;
            let choice = match token {
                Some(token) => crate::tags::SlotOverride::Label(token),
                None => crate::tags::SlotOverride::Off,
            };
            Some((slot, choice))
        })
        .collect())
}

fn slot_assignments_on(conn: &Connection) -> rusqlite::Result<Vec<Option<String>>> {
    let tags = custom_tags_on(conn)?;
    Ok(crate::tags::slot_assignments(&tags, &tag_slot_overrides_on(conn)?))
}

fn rebuild_tag_aliases(conn: &Connection) -> rusqlite::Result<()> {
    let tags = custom_tags_on(conn)?;
    let overrides = tag_slot_overrides_on(conn)?;
    conn.execute("DELETE FROM custom_tag_alias", [])?;
    let rows = crate::tags::alias_rows(&tags)
        .into_iter()
        .chain(crate::tags::slot_alias_rows(&tags, &overrides));
    for (keyword, tag_token) in rows {
        conn.execute(
            "INSERT OR IGNORE INTO custom_tag_alias (keyword, tag_token) VALUES (?1, ?2)",
            rusqlite::params![keyword, tag_token],
        )?;
    }
    conn.execute(
        "DELETE FROM message_keywords WHERE EXISTS (
            SELECT 1 FROM message_tag a
            JOIN custom_tag t ON t.tag_token = a.tag_token
            WHERE a.aster_id = message_keywords.aster_id AND t.keyword = message_keywords.keyword
         ) OR EXISTS (
            SELECT 1 FROM message_tag a
            JOIN custom_tag_alias l ON l.tag_token = a.tag_token
            WHERE a.aster_id = message_keywords.aster_id AND l.keyword = message_keywords.keyword
         )",
        [],
    )?;
    Ok(())
}

fn escape_fts_snippet(raw: Option<String>) -> Option<String> {
    raw.map(|s| {
        s.replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;")
            .replace('"', "&quot;")
            .replace(FTS_MARK_START, "<mark>")
            .replace(FTS_MARK_END, "</mark>")
    })
}

fn sanitize_fts_query(input: &str) -> String {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let tokens: Vec<String> = trimmed
        .split_whitespace()
        .filter_map(|tok| {
            let cleaned: String = tok
                .chars()
                .filter(|c| c.is_alphanumeric() || *c == '\'' || *c == '-' || *c == '_' || *c == '@' || *c == '.')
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

impl Database {

    pub(crate) fn clears(&self) -> u64 {
        self.clears.load(std::sync::atomic::Ordering::SeqCst)
    }

    pub fn with_conn<F, R>(&self, f: F) -> Result<R, String>
    where
        F: FnOnce(&Connection) -> Result<R, rusqlite::Error>,
    {
        without_starving_the_runtime(|| {
            let conn = self.conn.lock().map_err(|e| e.to_string())?;
            f(&conn).map_err(|e| e.to_string())
        })
    }

    pub fn write_batch<R>(&self, f: impl Fn(&WriteBatch<'_>) -> R) -> R {
        without_starving_the_runtime(|| {
            let conn = match self.conn.lock() {
                Ok(conn) => conn,
                Err(poisoned) => poisoned.into_inner(),
            };
            match conn.unchecked_transaction() {
                Ok(tx) => {
                    let out = f(&WriteBatch { conn: &tx });
                    match tx.commit() {
                        Ok(()) => return out,
                        Err(e) => {
                            tracing::warn!("write batch commit failed, writing one at a time: {}", e);
                            if !conn.is_autocommit() {
                                let _ = conn.execute_batch("ROLLBACK");
                            }
                        }
                    }
                }
                Err(e) => tracing::warn!("write batch runs without a transaction: {}", e),
            }
            f(&WriteBatch { conn: &conn })
        })
    }

    pub fn upsert_cached_message(
        &self,
        aster_id: &str,
        folder: &str,
        subject: Option<&str>,
        sender: Option<&str>,
        recipients: Option<&str>,
        date: Option<&str>,
        size: i64,
        body_text: Option<&str>,
        raw_headers: Option<&str>,
    ) -> Result<bool, String> {
        self.with_conn(|conn| {
            upsert_cached_message_on(
                conn, aster_id, folder, subject, sender, recipients, date, size, body_text, raw_headers,
            )
        })
    }

    pub fn set_cached_raw_headers(&self, aster_id: &str, raw_headers: &str) -> Result<(), String> {
        self.with_conn(|conn| {
            let raw_headers = held_raw_headers(conn, aster_id, Some(raw_headers))?;
            conn.execute(
                "UPDATE message_cache SET raw_headers = ?2 WHERE aster_id = ?1",
                rusqlite::params![aster_id, raw_headers],
            )?;
            refresh_thread_keys_on(conn, aster_id)?;
            Ok(())
        })
    }

    pub fn body_cached(&self, aster_id: &str) -> bool {
        self.with_conn(|conn| {
            let cached: Option<i64> = conn
                .query_row(
                    "SELECT body_cached FROM message_cache WHERE aster_id = ?1",
                    rusqlite::params![aster_id],
                    |row| row.get(0),
                )
                .ok();
            Ok(cached == Some(1))
        })
        .unwrap_or(false)
    }

    pub fn update_cached_body(
        &self,
        aster_id: &str,
        body_text: &str,
        raw_headers: Option<&str>,
    ) -> Result<(), String> {
        self.write_cached_body(aster_id, body_text, raw_headers, true)
    }

    pub fn update_opened_body(&self, aster_id: &str, body_text: &str, raw_headers: &str) -> Result<(), String> {
        self.write_cached_body(aster_id, body_text, Some(raw_headers), false)
    }

    fn write_cached_body(
        &self,
        aster_id: &str,
        body_text: &str,
        raw_headers: Option<&str>,
        keep_unverified: bool,
    ) -> Result<(), String> {
        self.with_conn(|conn| write_body_in(conn, aster_id, body_text, raw_headers, keep_unverified))
    }

    pub fn update_cached_subject(&self, aster_id: &str, subject: &str) -> Result<(), String> {
        let single_line: String = subject
            .chars()
            .map(|c| if matches!(c, '\r' | '\n' | '\t') { ' ' } else { c })
            .collect();
        let subject = strip_c0_controls(single_line.trim());
        self.with_conn(|conn| {
            conn.execute(
                "UPDATE message_cache SET subject=?2 WHERE aster_id=?1",
                rusqlite::params![aster_id, subject],
            )?;
            let keys = refresh_thread_keys_on(conn, aster_id)?;
            rejoin_thread_on(conn, aster_id, &keys)
        })
    }

    pub fn note_server_thread(&self, aster_id: &str, token: &str) -> Result<bool, String> {
        self.with_conn(|conn| {
            let raw: Option<String> = conn
                .query_row("SELECT raw_headers FROM message_cache WHERE aster_id=?1", [aster_id], |r| r.get(0))
                .optional()?
                .flatten();
            let Some(serde_json::Value::Object(mut meta)) = raw.and_then(|raw| serde_json::from_str(&raw).ok()) else {
                return Ok(false);
            };
            meta.insert(crate::threading::SERVER_THREAD_META_KEY.to_string(), token.into());
            conn.execute(
                "UPDATE message_cache SET raw_headers=?2 WHERE aster_id=?1",
                rusqlite::params![aster_id, serde_json::Value::Object(meta).to_string()],
            )?;
            let keys = refresh_thread_keys_on(conn, aster_id)?;
            rejoin_thread_on(conn, aster_id, &keys)?;
            Ok(true)
        })
    }

    pub fn update_cached_addressing(
        &self,
        aster_id: &str,
        sender: Option<&str>,
        recipients: Option<&str>,
        date: &str,
    ) -> Result<(), String> {
        let single_line = |text: &str| {
            let flat: String = text
                .chars()
                .map(|c| if matches!(c, '\r' | '\n' | '\t') { ' ' } else { c })
                .collect();
            strip_c0_controls(flat.trim())
        };
        let sender = sender.map(single_line).filter(|s| !s.is_empty());
        let recipients = recipients.map(single_line).filter(|s| !s.is_empty());
        let date = single_line(date);
        self.with_conn(|conn| {
            conn.execute(
                "UPDATE message_cache SET sender=COALESCE(?2, sender), recipients=?3, date=?4 WHERE aster_id=?1",
                rusqlite::params![aster_id, sender, recipients, date],
            )?;
            Ok(())
        })
    }

    pub fn list_ids_with_body(&self, body_text: &str, limit: usize) -> Result<Vec<String>, String> {
        let limit = i64::try_from(limit).unwrap_or(i64::MAX);
        self.with_conn(|conn| {
            let mut stmt = conn.prepare(&format!(
                "SELECT aster_id FROM message_cache WHERE {} ORDER BY created_at DESC LIMIT ?1",
                body_is_predicate(body_text),
            ))?;
            let rows = stmt.query_map([limit], |row| row.get::<_, String>(0))?;
            let mut out = Vec::new();
            for row in rows {
                out.push(row?);
            }
            Ok(out)
        })
    }

    pub fn list_sealed_ids(&self, limit: usize) -> Result<Vec<String>, String> {
        let limit = i64::try_from(limit).unwrap_or(i64::MAX);
        self.with_conn(|conn| {
            let mut stmt = conn.prepare(&format!(
                "SELECT aster_id FROM message_cache WHERE {} ORDER BY created_at DESC LIMIT ?1",
                sealed_body_predicate(),
            ))?;
            let rows = stmt.query_map([limit], |row| row.get::<_, String>(0))?;
            let ids = rows.collect::<rusqlite::Result<Vec<_>>>();
            ids
        })
    }

    pub fn list_ids_with_meta_key(&self, key: &str, limit: usize) -> Result<Vec<String>, String> {
        let limit = i64::try_from(limit).unwrap_or(i64::MAX);
        let needle = format!("\"{}\":", key);
        self.with_conn(|conn| {
            let mut stmt = conn.prepare(
                "SELECT aster_id FROM message_cache WHERE body_cached = 1 AND instr(raw_headers, ?1) > 0 ORDER BY created_at DESC LIMIT ?2",
            )?;
            let rows = stmt.query_map(rusqlite::params![needle, limit], |row| row.get::<_, String>(0))?;
            let ids = rows.collect::<rusqlite::Result<Vec<_>>>();
            ids
        })
    }

    pub fn remove_meta_key(&self, aster_id: &str, key: &str) -> Result<(), String> {
        self.with_conn(|conn| {
            let raw: Option<String> = conn
                .query_row("SELECT raw_headers FROM message_cache WHERE aster_id=?1", [aster_id], |r| r.get(0))
                .optional()?
                .flatten();
            let Some(serde_json::Value::Object(mut meta)) = raw.and_then(|raw| serde_json::from_str(&raw).ok()) else {
                return Ok(());
            };
            if meta.remove(key).is_some() {
                conn.execute(
                    "UPDATE message_cache SET raw_headers=?2 WHERE aster_id=?1",
                    rusqlite::params![aster_id, serde_json::Value::Object(meta).to_string()],
                )?;
            }
            Ok(())
        })
    }

    pub fn list_bodies_starting_with(
        &self,
        marker: &str,
        limit: usize,
    ) -> Result<Vec<(String, String)>, String> {
        let limit = i64::try_from(limit).unwrap_or(i64::MAX);
        self.with_conn(|conn| {
            let mut stmt = conn.prepare(&format!(
                "SELECT aster_id, body_text FROM message_cache WHERE {} ORDER BY created_at DESC LIMIT ?1",
                body_starts_with_predicate(marker),
            ))?;
            let rows = stmt.query_map([limit], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })?;
            let mut out = Vec::new();
            for row in rows {
                out.push(row?);
            }
            Ok(out)
        })
    }

    pub fn list_cached_messages(&self, folder: &str) -> Result<Vec<CachedMessage>, String> {
        self.with_conn(|conn| {
            let mut stmt = conn.prepare(
                "SELECT m.aster_id, m.folder, m.subject, m.sender, m.recipients, m.date, m.size, m.flags, m.body_text, m.raw_headers, COALESCE(u.imap_uid, 0), m.thread_id, m.attachments_state
                 FROM message_cache m
                 LEFT JOIN uid_map u ON u.aster_id = m.aster_id AND u.folder = m.folder
                 WHERE m.folder = ?1
                 ORDER BY u.imap_uid ASC",
            )?;
            let rows = stmt.query_map([folder], |row| {
                Ok(CachedMessage {
                    aster_id: row.get(0)?,
                    folder: row.get(1)?,
                    subject: row.get(2)?,
                    sender: row.get(3)?,
                    recipients: row.get(4)?,
                    date: row.get(5)?,
                    size: row.get(6)?,
                    flags: row.get(7)?,
                    body_text: row.get(8)?,
                    raw_headers: row.get(9)?,
                    imap_uid: row.get::<_, i64>(10)? as u32,
                    thread_id: row.get(11)?,
                    attachments_state: row.get(12)?,
                })
            })?;
            let mut out = Vec::new();
            for r in rows {
                out.push(r?);
            }
            Ok(out)
        })
    }

    pub fn list_cached_message_meta_for_uids(
        &self,
        folder: &str,
        uids: &[u32],
    ) -> Result<Vec<CachedMessage>, String> {
        let mut uids = uids.to_vec();
        uids.sort_unstable();
        uids.dedup();
        self.with_conn(|conn| {
            let mut out = Vec::new();
            for chunk in uids.chunks(SQL_IN_CHUNK) {
                let sql = format!(
                    "SELECT m.aster_id, m.folder, m.subject, m.sender, m.recipients, m.date, m.size, m.flags, NULL, m.raw_headers, u.imap_uid, m.thread_id, m.attachments_state
                     FROM uid_map u
                     JOIN message_cache m ON m.aster_id = u.aster_id AND m.folder = u.folder
                     WHERE u.folder = ? AND u.imap_uid IN ({})
                     ORDER BY u.imap_uid ASC",
                    sql_placeholders(chunk.len()),
                );
                let mut stmt = conn.prepare(&sql)?;
                let params = std::iter::once(rusqlite::types::Value::from(folder.to_string()))
                    .chain(chunk.iter().map(|uid| rusqlite::types::Value::from(*uid as i64)));
                let rows = stmt.query_map(rusqlite::params_from_iter(params), |row| {
                    Ok(CachedMessage {
                        aster_id: row.get(0)?,
                        folder: row.get(1)?,
                        subject: row.get(2)?,
                        sender: row.get(3)?,
                        recipients: row.get(4)?,
                        date: row.get(5)?,
                        size: row.get(6)?,
                        flags: row.get(7)?,
                        body_text: row.get(8)?,
                        raw_headers: row.get(9)?,
                        imap_uid: row.get::<_, i64>(10)? as u32,
                        thread_id: row.get(11)?,
                        attachments_state: row.get(12)?,
                    })
                })?;
                for r in rows {
                    out.push(r?);
                }
            }
            Ok(out)
        })
    }

    pub fn list_cached_message_meta(&self, folder: &str) -> Result<Vec<CachedMessage>, String> {
        self.with_conn(|conn| {
            let mut stmt = conn.prepare(
                "SELECT m.aster_id, m.folder, m.subject, m.sender, m.recipients, m.date, m.size, m.flags, NULL, m.raw_headers, COALESCE(u.imap_uid, 0), m.thread_id, m.attachments_state
                 FROM message_cache m
                 LEFT JOIN uid_map u ON u.aster_id = m.aster_id AND u.folder = m.folder
                 WHERE m.folder = ?1
                 ORDER BY u.imap_uid ASC",
            )?;
            let rows = stmt.query_map([folder], |row| {
                Ok(CachedMessage {
                    aster_id: row.get(0)?,
                    folder: row.get(1)?,
                    subject: row.get(2)?,
                    sender: row.get(3)?,
                    recipients: row.get(4)?,
                    date: row.get(5)?,
                    size: row.get(6)?,
                    flags: row.get(7)?,
                    body_text: row.get(8)?,
                    raw_headers: row.get(9)?,
                    imap_uid: row.get::<_, i64>(10)? as u32,
                    thread_id: row.get(11)?,
                    attachments_state: row.get(12)?,
                })
            })?;
            let mut out = Vec::new();
            for r in rows {
                out.push(r?);
            }
            Ok(out)
        })
    }

    pub fn count_cached_messages(&self, folder: &str) -> Result<u32, String> {
        self.with_conn(|conn| {
            let n: i64 = conn.query_row(
                "SELECT COUNT(*) FROM message_cache WHERE folder = ?1",
                [folder],
                |r| r.get(0),
            )?;
            Ok(n as u32)
        })
    }

    pub fn count_unread_messages(&self, folder: &str) -> Result<u32, String> {
        self.with_conn(|conn| {
            let n: i64 = conn.query_row(
                "SELECT COUNT(*) FROM message_cache WHERE folder = ?1 AND (flags & 1) = 0",
                [folder],
                |r| r.get(0),
            )?;
            Ok(n as u32)
        })
    }

    pub fn delete_message_by_uid(&self, uid: i64, folder: &str) -> Result<(), String> {
        self.with_conn(|conn| delete_message_by_uid_on(conn, uid, folder))
    }

    pub fn set_folder_if_changed(&self, aster_id: &str, folder: &str) -> Result<(), String> {
        self.with_conn(|conn| {
            let changed = conn.execute(
                "UPDATE message_cache SET folder = ?2 WHERE aster_id = ?1 AND folder != ?2",
                rusqlite::params![aster_id, folder],
            )?;
            if changed > 0 {
                conn.execute(
                    "DELETE FROM uid_map WHERE aster_id = ?1 AND folder != ?2",
                    rusqlite::params![aster_id, folder],
                )?;
            }
            Ok(())
        })
    }

    pub(crate) fn set_aster_sender_scope(&self, scope: crate::crypto::internal_send::AsterSenderScope) {
        *self.aster_sender_scope.lock().unwrap_or_else(|e| e.into_inner()) = Some(scope);
    }

    pub(crate) fn aster_sender_scope(&self) -> Option<crate::crypto::internal_send::AsterSenderScope> {
        self.aster_sender_scope
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub(crate) fn pin_appended(&self, aster_id: &str, folder: &str) {
        let mut pins = self.append_pins.lock().unwrap_or_else(|e| e.into_inner());
        let now = std::time::Instant::now();
        if pins.len() >= self.append_pin_sweep_len() {
            self.sweep_append_pins(&mut pins, now);
        }
        pins.insert(
            aster_id.to_string(),
            AppendPin {
                folder: folder.to_string(),
                at: now,
            },
        );
    }

    fn sweep_append_pins(&self, pins: &mut HashMap<String, AppendPin>, now: std::time::Instant) {
        let sync_passes = self
            .sync_passes
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let dropped = sweep_append_pins(pins, now, &sync_passes);
        if dropped.is_some_and(|at| sync_passes.iter().any(|started| *started <= at)) {
            tracing::warn!(
                "sync: a pass running for over an hour lost its append pins; its remaining prunes and listing writes wait for the next pass"
            );
        }
        let mut dropped_until = self
            .append_pins_dropped_until
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        *dropped_until = (*dropped_until).max(dropped);
        self.append_pin_sweep_len.store(
            (2 * pins.len()).max(APPEND_PIN_SWEEP_LEN),
            std::sync::atomic::Ordering::Relaxed,
        );
    }

    fn pins_dropped_since(&self, since: std::time::Instant) -> bool {
        self.append_pins_dropped_until
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_some_and(|until| until >= since)
    }

    fn append_pin_sweep_len(&self) -> usize {
        self.append_pin_sweep_len.load(std::sync::atomic::Ordering::Relaxed)
    }

    pub(crate) fn begin_sync_pass(&self) -> SyncPassGuard<'_> {
        let started = std::time::Instant::now();
        self.sync_passes
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(started);
        SyncPassGuard { db: self, started }
    }

    #[cfg(test)]
    pub(crate) fn oldest_sync_pass(&self) -> Option<std::time::Instant> {
        self.sync_passes
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .min()
            .copied()
    }

    pub(crate) fn unless_listing_predates_append<T>(
        &self,
        aster_id: &str,
        folder: &str,
        listed_at: std::time::Instant,
        write: impl FnOnce() -> T,
    ) -> Option<T> {
        let pins = self.append_pins.lock().unwrap_or_else(|e| e.into_inner());
        if self.pins_dropped_since(listed_at)
            || pins
                .get(aster_id)
                .is_some_and(|pin| pin.folder != folder && pin.at >= listed_at)
        {
            return None;
        }
        Some(write())
    }

    pub(crate) fn pin_flags(&self, aster_ids: &[String]) {
        if aster_ids.is_empty() {
            return;
        }
        let mut pins = self.flag_pins.lock().unwrap_or_else(|e| e.into_inner());
        let now = std::time::Instant::now();
        if pins.len() >= APPEND_PIN_SWEEP_LEN {
            pins.retain(|_, at| now.duration_since(*at) < APPEND_PIN_TTL);
        }
        for aster_id in aster_ids {
            pins.insert(aster_id.clone(), now);
        }
    }

    pub(crate) fn flags_set_since(&self, aster_id: &str, since: std::time::Instant) -> bool {
        self.flag_pins
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(aster_id)
            .is_some_and(|at| *at >= since)
    }

    pub(crate) fn unless_appended_since<T>(
        &self,
        aster_id: &str,
        since: std::time::Instant,
        write: impl FnOnce() -> T,
    ) -> Option<T> {
        let pins = self.append_pins.lock().unwrap_or_else(|e| e.into_inner());
        if self.pins_dropped_since(since) || pins.get(aster_id).is_some_and(|pin| pin.at >= since) {
            return None;
        }
        Some(write())
    }

    pub fn remove_uid_mapping(&self, uid: i64, folder: &str) -> Result<(), String> {
        self.with_conn(|conn| remove_uid_mapping_on(conn, uid, folder))
    }

    pub fn delete_message_by_aster_id(&self, aster_id: &str) -> Result<(), String> {
        self.with_conn(|conn| delete_message_by_aster_id_on(conn, aster_id))
    }

    pub fn get_message_flags_by_id(&self, aster_id: &str) -> Result<i64, String> {
        self.with_conn(|conn| {
            conn.query_row(
                "SELECT flags FROM message_cache WHERE aster_id = ?1",
                rusqlite::params![aster_id],
                |r| r.get::<_, i64>(0),
            )
        })
    }

    pub fn cached_sync_states(
        &self,
        aster_ids: &[&str],
    ) -> Result<HashMap<String, CachedSyncState>, String> {
        let mut out: HashMap<String, CachedSyncState> = HashMap::new();
        if aster_ids.is_empty() {
            return Ok(out);
        }
        self.with_conn(|conn| {
            for chunk in aster_ids.chunks(500) {
                let placeholders = vec!["?"; chunk.len()].join(",");
                let mut stmt = conn.prepare(&format!(
                    "SELECT aster_id, body_cached, folder, flags, raw_headers
                     FROM message_cache WHERE aster_id IN ({})",
                    placeholders
                ))?;
                let rows = stmt.query_map(rusqlite::params_from_iter(chunk.iter()), |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        CachedSyncState {
                            body_cached: r.get::<_, i64>(1)? == 1,
                            folder: r.get(2)?,
                            flags: r.get(3)?,
                            raw_headers: r.get(4)?,
                            uid_folders: Vec::new(),
                        },
                    ))
                })?;
                for row in rows {
                    let (id, state) = row?;
                    out.insert(id, state);
                }
                let mut stmt = conn.prepare(&format!(
                    "SELECT aster_id, folder FROM uid_map WHERE aster_id IN ({})",
                    placeholders
                ))?;
                let rows = stmt.query_map(rusqlite::params_from_iter(chunk.iter()), |r| {
                    Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
                })?;
                for row in rows {
                    let (id, folder) = row?;
                    if let Some(state) = out.get_mut(&id) {
                        state.uid_folders.push(folder);
                    }
                }
            }
            Ok(())
        })?;
        Ok(out)
    }

    pub fn set_message_flags_if_unchanged(
        &self,
        updates: &[(String, i64, i64)],
    ) -> Result<Vec<String>, String> {
        if updates.is_empty() {
            return Ok(Vec::new());
        }
        self.with_conn(|conn| {
            let tx = conn.unchecked_transaction()?;
            let mut stale = Vec::new();
            {
                let mut stmt = tx.prepare(
                    "UPDATE message_cache SET flags = ?1 WHERE aster_id = ?2 AND flags = ?3",
                )?;
                for (aster_id, expected, flags) in updates {
                    if stmt.execute(rusqlite::params![flags, aster_id, expected])? == 0 {
                        stale.push(aster_id.clone());
                    }
                }
            }
            tx.commit()?;
            Ok(stale)
        })
    }

    pub fn set_message_flags_by_id(&self, aster_id: &str, new_flags: i64) -> Result<(), String> {
        self.with_conn(|conn| {
            conn.execute(
                "UPDATE message_cache SET flags = ?1 WHERE aster_id = ?2",
                rusqlite::params![new_flags, aster_id],
            )?;
            Ok(())
        })
    }

    pub fn record_pending_flag_pushes(&self, changes: &[(String, bool)], bit: i64) -> Result<(), String> {
        if changes.is_empty() {
            return Ok(());
        }
        let now = unix_millis() as i64;
        self.with_conn(|conn| {
            let tx = conn.unchecked_transaction()?;
            {
                let mut stmt = tx.prepare(
                    "INSERT INTO pending_flag_push (aster_id, bit, value, attempts, queued_at)
                     VALUES (?1, ?2, ?3, 0, ?4)
                     ON CONFLICT(aster_id, bit) DO UPDATE SET
                        value = excluded.value, attempts = 0, queued_at = excluded.queued_at",
                )?;
                for (aster_id, value) in changes {
                    stmt.execute(rusqlite::params![aster_id, bit, *value as i64, now])?;
                }
            }
            tx.commit()
        })
    }

    pub fn clear_pending_flag_pushes(&self, aster_ids: &[String], bit: i64, value: bool) -> Result<(), String> {
        if aster_ids.is_empty() {
            return Ok(());
        }
        self.pin_flags(aster_ids);
        self.with_conn(|conn| {
            let tx = conn.unchecked_transaction()?;
            {
                let mut stmt = tx.prepare(
                    "DELETE FROM pending_flag_push WHERE aster_id = ?1 AND bit = ?2 AND value = ?3",
                )?;
                for aster_id in aster_ids {
                    stmt.execute(rusqlite::params![aster_id, bit, value as i64])?;
                }
            }
            tx.commit()
        })
    }

    pub fn note_failed_flag_push(&self, aster_id: &str, bit: i64, value: bool) -> Result<(), String> {
        self.with_conn(|conn| {
            conn.execute(
                "UPDATE pending_flag_push SET attempts = attempts + 1
                 WHERE aster_id = ?1 AND bit = ?2 AND value = ?3",
                rusqlite::params![aster_id, bit, value as i64],
            )?;
            Ok(())
        })
    }

    pub fn drop_exhausted_flag_pushes(&self, max_attempts: i64) -> Result<usize, String> {
        self.with_conn(|conn| {
            conn.execute(
                "DELETE FROM pending_flag_push WHERE attempts >= ?1",
                rusqlite::params![max_attempts],
            )
        })
    }

    pub fn drop_stale_flag_pushes(&self, max_age_ms: i64) -> Result<usize, String> {
        let queued_before = unix_millis() as i64 - max_age_ms;
        self.with_conn(|conn| {
            conn.execute(
                "DELETE FROM pending_flag_push WHERE queued_at < ?1",
                rusqlite::params![queued_before],
            )
        })
    }

    pub fn pending_flag_pushes(&self, min_age_ms: i64, limit: usize) -> Result<Vec<(String, i64, bool)>, String> {
        let queued_before = unix_millis() as i64 - min_age_ms;
        self.with_conn(|conn| {
            let mut stmt = conn.prepare(
                "SELECT aster_id, bit, value FROM pending_flag_push
                 WHERE queued_at <= ?1 ORDER BY queued_at LIMIT ?2",
            )?;
            let rows = stmt.query_map(rusqlite::params![queued_before, limit as i64], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?, r.get::<_, i64>(2)? != 0))
            })?;
            rows.collect()
        })
    }

    pub fn pending_flag_values(&self, aster_ids: &[&str]) -> Result<HashMap<String, Vec<(i64, bool)>>, String> {
        let mut out: HashMap<String, Vec<(i64, bool)>> = HashMap::new();
        if aster_ids.is_empty() {
            return Ok(out);
        }
        self.with_conn(|conn| {
            for chunk in aster_ids.chunks(500) {
                let placeholders = vec!["?"; chunk.len()].join(",");
                let mut stmt = conn.prepare(&format!(
                    "SELECT aster_id, bit, value FROM pending_flag_push WHERE aster_id IN ({})",
                    placeholders
                ))?;
                let rows = stmt.query_map(rusqlite::params_from_iter(chunk.iter()), |r| {
                    Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?, r.get::<_, i64>(2)? != 0))
                })?;
                for row in rows {
                    let (id, bit, value) = row?;
                    out.entry(id).or_default().push((bit, value));
                }
            }
            Ok(())
        })?;
        Ok(out)
    }

    /// IMAP keywords (user-defined flags such as Thunderbird's `$label1`
    /// tags) of one message. They live only in the bridge: the Aster API has
    /// no place for them. Keyed by message, so they survive moves and cache
    /// repairs.
    pub fn message_keywords(&self, aster_id: &str) -> Result<Vec<String>, String> {
        self.with_conn(|conn| {
            let mut stmt = conn.prepare(
                "SELECT keyword FROM message_keywords WHERE aster_id = ?1
                 UNION
                 SELECT t.keyword FROM message_tag a
                 JOIN custom_tag t ON t.tag_token = a.tag_token
                 WHERE a.aster_id = ?1 AND t.keyword IS NOT NULL
                 ORDER BY 1",
            )?;
            let rows = stmt
                .query_map([aster_id], |r| r.get::<_, String>(0))?
                .collect::<std::result::Result<Vec<_>, _>>()?;
            Ok(rows)
        })
    }

    pub fn keywords_for_messages(&self, aster_ids: &[String]) -> Result<HashMap<String, Vec<String>>, String> {
        self.with_conn(|conn| {
            let mut out: HashMap<String, Vec<String>> = HashMap::new();
            for chunk in unique_ids(aster_ids).chunks(SQL_IN_CHUNK) {
                let placeholders = sql_placeholders(chunk.len());
                let sql = format!(
                    "SELECT aster_id, keyword FROM message_keywords WHERE aster_id IN ({0})
                     UNION
                     SELECT a.aster_id, t.keyword FROM message_tag a
                     JOIN custom_tag t ON t.tag_token = a.tag_token
                     WHERE a.aster_id IN ({0}) AND t.keyword IS NOT NULL
                     UNION
                     SELECT a.aster_id, l.keyword FROM message_tag a
                     JOIN custom_tag_alias l ON l.tag_token = a.tag_token
                     WHERE a.aster_id IN ({0})
                     ORDER BY 2",
                    placeholders,
                );
                let mut stmt = conn.prepare(&sql)?;
                let rows = stmt.query_map(
                    rusqlite::params_from_iter(chunk.iter().chain(chunk.iter()).chain(chunk.iter())),
                    |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)),
                )?;
                for row in rows {
                    let (id, keyword) = row?;
                    out.entry(id).or_default().push(keyword);
                }
            }
            Ok(out)
        })
    }

    /// Keywords of every message in a folder that has any, by message id.
    pub fn folder_keywords(&self, folder: &str) -> Result<HashMap<String, Vec<String>>, String> {
        self.with_conn(|conn| {
            let mut stmt = conn.prepare(
                "SELECT k.aster_id, k.keyword FROM message_keywords k
                 JOIN message_cache m ON m.aster_id = k.aster_id
                 WHERE m.folder = ?1
                 UNION
                 SELECT a.aster_id, t.keyword FROM message_tag a
                 JOIN custom_tag t ON t.tag_token = a.tag_token
                 JOIN message_cache m ON m.aster_id = a.aster_id
                 WHERE m.folder = ?1 AND t.keyword IS NOT NULL
                 UNION
                 SELECT a.aster_id, l.keyword FROM message_tag a
                 JOIN custom_tag_alias l ON l.tag_token = a.tag_token
                 JOIN message_cache m ON m.aster_id = a.aster_id
                 WHERE m.folder = ?1
                 ORDER BY 2",
            )?;
            let mut out: HashMap<String, Vec<String>> = HashMap::new();
            let rows = stmt.query_map([folder], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
            })?;
            for row in rows {
                let (id, keyword) = row?;
                out.entry(id).or_default().push(keyword);
            }
            Ok(out)
        })
    }

    pub fn set_message_keywords(&self, aster_id: &str, keywords: &[String]) -> Result<(), String> {
        self.with_conn(|conn| {
            let tx = conn.unchecked_transaction()?;
            set_message_keywords_on(&tx, aster_id, keywords)?;
            tx.commit()
        })
    }

    pub fn local_keyword_messages(&self) -> Result<Vec<(String, Vec<String>)>, String> {
        self.with_conn(|conn| {
            let mut stmt = conn.prepare(
                "SELECT DISTINCT k.keyword, k.aster_id FROM message_keywords k
                 JOIN message_cache m ON m.aster_id = k.aster_id
                 ORDER BY k.keyword, k.aster_id",
            )?;
            let rows = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
            let mut out: Vec<(String, Vec<String>)> = Vec::new();
            for row in rows {
                let (keyword, id) = row?;
                match out.last_mut() {
                    Some((known, ids)) if known.eq_ignore_ascii_case(&keyword) => ids.push(id),
                    _ => out.push((keyword, vec![id])),
                }
            }
            Ok(out)
        })
    }

    pub fn list_custom_tags(&self) -> Result<Vec<CustomTag>, String> {
        self.with_conn(custom_tags_on)
    }

    pub fn replace_custom_tags(&self, tags: &[CustomTag]) -> Result<bool, String> {
        let mut incoming: Vec<CustomTag> = tags.to_vec();
        incoming.sort_by(|a, b| a.tag_token.cmp(&b.tag_token));
        incoming.dedup_by(|a, b| a.tag_token == b.tag_token);
        if self.list_custom_tags()? == incoming {
            return Ok(false);
        }
        self.with_conn(|conn| {
            let tx = conn.unchecked_transaction()?;
            tx.execute("DELETE FROM custom_tag", [])?;
            for tag in &incoming {
                tx.execute(
                    "INSERT INTO custom_tag (tag_token, server_id, name, keyword, position) VALUES (?1, ?2, ?3, ?4, ?5)",
                    rusqlite::params![tag.tag_token, tag.server_id, tag.name, tag.keyword, tag.position],
                )?;
            }
            tx.execute(
                "DELETE FROM message_tag WHERE tag_token NOT IN (SELECT tag_token FROM custom_tag)",
                [],
            )?;
            rebuild_tag_aliases(&tx)?;
            tx.commit()?;
            Ok(true)
        })
    }

    pub fn upsert_custom_tag(&self, tag: &CustomTag) -> Result<(), String> {
        self.with_conn(|conn| {
            let tx = conn.unchecked_transaction()?;
            tx.execute(
                "INSERT INTO custom_tag (tag_token, server_id, name, keyword, position)
                 VALUES (?1, ?2, ?3, CASE WHEN EXISTS (
                    SELECT 1 FROM custom_tag WHERE keyword = ?4 AND tag_token != ?1
                 ) THEN NULL ELSE ?4 END, ?5)
                 ON CONFLICT(tag_token) DO UPDATE SET
                    server_id = excluded.server_id,
                    name = excluded.name,
                    keyword = excluded.keyword,
                    position = excluded.position",
                rusqlite::params![tag.tag_token, tag.server_id, tag.name, tag.keyword, tag.position],
            )?;
            rebuild_tag_aliases(&tx)?;
            tx.commit()
        })
    }

    pub fn delete_custom_tag(&self, tag_token: &str) -> Result<Vec<String>, String> {
        self.with_conn(|conn| {
            let tx = conn.unchecked_transaction()?;
            let ids = {
                let mut stmt = tx.prepare("SELECT aster_id FROM message_tag WHERE tag_token = ?1")?;
                let rows = stmt
                    .query_map([tag_token], |r| r.get::<_, String>(0))?
                    .collect::<std::result::Result<Vec<_>, _>>()?;
                rows
            };
            tx.execute("DELETE FROM message_tag WHERE tag_token = ?1", [tag_token])?;
            tx.execute("DELETE FROM custom_tag WHERE tag_token = ?1", [tag_token])?;
            rebuild_tag_aliases(&tx)?;
            tx.commit()?;
            Ok(ids)
        })
    }

    pub fn builtin_tag_slots(&self) -> Result<Vec<Option<String>>, String> {
        self.with_conn(slot_assignments_on)
    }

    pub fn builtin_tag_slot_overrides(&self) -> Result<HashMap<usize, crate::tags::SlotOverride>, String> {
        self.with_conn(tag_slot_overrides_on)
    }

    pub fn set_builtin_tag_slot(
        &self,
        slot: usize,
        choice: Option<&crate::tags::SlotOverride>,
    ) -> Result<Vec<String>, String> {
        if !(1..=crate::tags::BUILTIN_TAG_SLOTS).contains(&slot) {
            return Err("unknown tag slot".to_string());
        }
        let token = match choice {
            Some(crate::tags::SlotOverride::Label(token)) => Some(token.clone()),
            _ => None,
        };
        if let Some(token) = &token {
            if !self.list_custom_tags()?.iter().any(|tag| tag.tag_token == *token) {
                return Err("unknown label".to_string());
            }
        }
        self.with_conn(|conn| {
            let tx = conn.unchecked_transaction()?;
            let before = slot_assignments_on(&tx)?;
            let slot_value = slot as i64;
            if choice.is_none() {
                tx.execute("DELETE FROM builtin_tag_slot WHERE slot = ?1", [slot_value])?;
            } else {
                if let Some(token) = &token {
                    tx.execute(
                        "DELETE FROM builtin_tag_slot WHERE tag_token = ?1 AND slot != ?2",
                        rusqlite::params![token, slot_value],
                    )?;
                }
                tx.execute(
                    "INSERT INTO builtin_tag_slot (slot, tag_token) VALUES (?1, ?2)
                     ON CONFLICT(slot) DO UPDATE SET tag_token = excluded.tag_token",
                    rusqlite::params![slot_value, token],
                )?;
            }
            rebuild_tag_aliases(&tx)?;
            let after = slot_assignments_on(&tx)?;
            let mut moved: Vec<&str> = Vec::new();
            for (old, new) in before.iter().zip(after.iter()) {
                if old != new {
                    moved.extend(old.as_deref());
                    moved.extend(new.as_deref());
                }
            }
            let mut ids: Vec<String> = Vec::new();
            {
                let mut stmt = tx.prepare("SELECT aster_id FROM message_tag WHERE tag_token = ?1")?;
                for token in moved {
                    for id in stmt.query_map([token], |r| r.get::<_, String>(0))? {
                        let id = id?;
                        if !ids.contains(&id) {
                            ids.push(id);
                        }
                    }
                }
            }
            tx.commit()?;
            Ok(ids)
        })
    }

    pub fn messages_with_tag(&self, tag_token: &str) -> Result<Vec<String>, String> {
        self.with_conn(|conn| {
            let mut stmt = conn.prepare("SELECT aster_id FROM message_tag WHERE tag_token = ?1")?;
            let rows = stmt
                .query_map([tag_token], |r| r.get::<_, String>(0))?
                .collect::<std::result::Result<Vec<_>, _>>()?;
            Ok(rows)
        })
    }

    pub fn message_tags(&self, aster_ids: &[String]) -> Result<HashMap<String, Vec<String>>, String> {
        self.with_conn(|conn| {
            let mut stmt = conn.prepare(
                "SELECT tag_token FROM message_tag WHERE aster_id = ?1 ORDER BY tag_token",
            )?;
            let mut out: HashMap<String, Vec<String>> = HashMap::new();
            for id in aster_ids {
                let tokens = stmt
                    .query_map([id], |r| r.get::<_, String>(0))?
                    .collect::<std::result::Result<Vec<_>, _>>()?;
                if !tokens.is_empty() {
                    out.insert(id.clone(), tokens);
                }
            }
            Ok(out)
        })
    }

    pub fn set_message_tags(&self, aster_id: &str, tag_tokens: &[String]) -> Result<bool, String> {
        let mut wanted: Vec<String> = tag_tokens.to_vec();
        wanted.sort();
        wanted.dedup();
        let current = self
            .message_tags(&[aster_id.to_string()])?
            .remove(aster_id)
            .unwrap_or_default();
        if current == wanted {
            return Ok(false);
        }
        self.with_conn(|conn| {
            let tx = conn.unchecked_transaction()?;
            tx.execute("DELETE FROM message_tag WHERE aster_id = ?1", [aster_id])?;
            for token in &wanted {
                tx.execute(
                    "INSERT OR IGNORE INTO message_tag (aster_id, tag_token) VALUES (?1, ?2)",
                    rusqlite::params![aster_id, token],
                )?;
            }
            tx.commit()?;
            Ok(true)
        })
    }

    pub fn add_message_tag(&self, aster_ids: &[String], tag_token: &str) -> Result<(), String> {
        self.with_conn(|conn| {
            let tx = conn.unchecked_transaction()?;
            for id in aster_ids {
                tx.execute(
                    "INSERT OR IGNORE INTO message_tag (aster_id, tag_token) VALUES (?1, ?2)",
                    rusqlite::params![id, tag_token],
                )?;
                tx.execute(
                    "DELETE FROM message_keywords WHERE aster_id = ?1 AND (keyword IN (
                        SELECT keyword FROM custom_tag WHERE tag_token = ?2 AND keyword IS NOT NULL
                     ) OR keyword IN (
                        SELECT keyword FROM custom_tag_alias WHERE tag_token = ?2
                     ))",
                    rusqlite::params![id, tag_token],
                )?;
            }
            tx.commit()
        })
    }

    pub fn remove_message_tag(&self, aster_ids: &[String], tag_token: &str) -> Result<(), String> {
        self.with_conn(|conn| {
            let tx = conn.unchecked_transaction()?;
            for id in aster_ids {
                tx.execute(
                    "DELETE FROM message_tag WHERE aster_id = ?1 AND tag_token = ?2",
                    rusqlite::params![id, tag_token],
                )?;
            }
            tx.commit()
        })
    }

    pub fn list_non_rfc3339_dates(&self) -> Result<Vec<(String, String)>, String> {
        self.with_conn(|conn| {
            let mut stmt = conn.prepare(
                "SELECT aster_id, date FROM message_cache
                 WHERE date IS NOT NULL AND date NOT LIKE '____-__-__T%'",
            )?;
            let rows = stmt
                .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?
                .collect::<std::result::Result<Vec<_>, _>>()?;
            Ok(rows)
        })
    }

    pub fn set_message_date(&self, aster_id: &str, date: &str) -> Result<(), String> {
        self.with_conn(|conn| {
            conn.execute(
                "UPDATE message_cache SET date = ?2 WHERE aster_id = ?1",
                rusqlite::params![aster_id, date],
            )?;
            Ok(())
        })
    }

    pub fn list_all_cached_id_folder_dates(
        &self,
    ) -> Result<Vec<(String, String, Option<String>)>, String> {
        self.with_conn(|conn| {
            let mut stmt = conn.prepare("SELECT aster_id, folder, date FROM message_cache")?;
            let rows = stmt
                .query_map([], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, Option<String>>(2)?,
                    ))
                })?
                .collect::<std::result::Result<Vec<_>, _>>()?;
            Ok(rows)
        })
    }

    pub fn list_all_message_ids(&self) -> Result<Vec<String>, String> {
        self.with_conn(|conn| {
            let mut stmt = conn.prepare("SELECT aster_id FROM message_cache ORDER BY created_at DESC LIMIT 500")?;
            let rows = stmt.query_map([], |r| r.get::<_, String>(0))?
                .collect::<std::result::Result<Vec<_>, _>>()?;
            Ok(rows)
        })
    }

    pub fn update_message_flags(&self, imap_uid: i64, folder: &str, new_flags: i64) -> Result<(), String> {
        self.with_conn(|conn| update_message_flags_on(conn, imap_uid, folder, new_flags))
    }

    pub fn assign_uid_if_missing(&self, folder: &str, aster_id: &str) -> Result<u32, String> {
        self.with_conn(|conn| assign_uid_if_missing_on(conn, folder, aster_id))
    }

    pub fn uid_next(&self, folder: &str) -> Result<u32, String> {
        let stored = self
            .get_sync_state(&format!("uidnext:{}", folder))?
            .and_then(|s| s.parse::<u32>().ok())
            .unwrap_or(0);
        let max = self.max_uid(folder)?;
        Ok(stored.max(max.saturating_add(1)).max(1))
    }

    pub fn max_uid(&self, folder: &str) -> Result<u32, String> {
        self.with_conn(|conn| {
            let n: i64 = conn.query_row(
                "SELECT COALESCE(MAX(imap_uid), 0) FROM uid_map WHERE folder = ?1",
                [folder],
                |r| r.get(0),
            )?;
            Ok(n as u32)
        })
    }

    pub fn get_sync_state(&self, key: &str) -> Result<Option<String>, String> {
        self.with_conn(|conn| {
            conn.query_row(
                "SELECT value FROM sync_state WHERE key = ?1",
                [key],
                |r| r.get::<_, String>(0),
            )
            .map(Some)
            .or_else(|e| {
                if matches!(e, rusqlite::Error::QueryReturnedNoRows) {
                    Ok(None)
                } else {
                    Err(e)
                }
            })
        })
    }

    pub fn earliest_account_bound_floor(&self, pin_id: &str) -> Result<Option<i64>, String> {
        self.with_conn(|conn| {
            conn.query_row(
                "SELECT MIN(floor_at) FROM account_bound_floor WHERE pin_id = ?1 AND floor_at > 0",
                rusqlite::params![pin_id],
                |r| r.get::<_, Option<i64>>(0),
            )
        })
    }

    #[cfg(test)]
    pub fn account_unbound_openings_after_any_address(
        &self,
        pin_id: &str,
        floor_at: i64,
    ) -> Result<Vec<(String, String)>, String> {
        self.with_conn(|conn| {
            let mut stmt = conn.prepare(
                "SELECT address, aster_id FROM account_unbound_opening WHERE pin_id = ?1 AND received_at > ?2",
            )?;
            let rows = stmt.query_map(rusqlite::params![pin_id, floor_at], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
            })?;
            rows.collect::<Result<Vec<(String, String)>, _>>()
        })
    }

    pub fn account_unbound_openings_past_floor(&self) -> Result<Vec<(String, String, String)>, String> {
        self.with_conn(|conn| {
            let mut stmt = conn.prepare(
                "SELECT o.pin_id, o.address, o.aster_id FROM account_unbound_opening o
                 JOIN (
                    SELECT pin_id, MIN(floor_at) AS floor_at FROM account_bound_floor WHERE floor_at > 0 GROUP BY pin_id
                 ) f ON f.pin_id = o.pin_id
                 WHERE o.received_at > f.floor_at
                 ORDER BY o.pin_id, o.address, o.aster_id",
            )?;
            let rows = stmt.query_map([], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?))
            })?;
            rows.collect::<Result<Vec<(String, String, String)>, _>>()
        })
    }

    pub fn record_account_bound_floor(&self, pin_id: &str, address: &str, floor_at: i64) -> Result<(), String> {
        self.with_conn(|conn| {
            conn.execute(
                "INSERT INTO account_bound_floor (pin_id, address, floor_at) VALUES (?1, ?2, ?3)
                 ON CONFLICT(pin_id, address) DO UPDATE SET floor_at = MIN(floor_at, excluded.floor_at)",
                rusqlite::params![pin_id, address, floor_at],
            )?;
            Ok(())
        })
    }

    pub fn claim_sender_key_check(&self, account_id: &str, aster_id: &str) -> Result<bool, String> {
        self.with_conn(|conn| {
            let added = conn.execute(
                "INSERT OR IGNORE INTO sender_key_check (account_id, aster_id) VALUES (?1, ?2)",
                [account_id, aster_id],
            )?;
            if added > 0 {
                conn.execute(
                    "DELETE FROM sender_key_check WHERE check_order <= ?1",
                    [conn.last_insert_rowid() - SENDER_KEY_CHECKS_KEPT],
                )?;
            }
            Ok(added > 0)
        })
    }

    pub fn opening_owner(&self, account_id: &str, record_key: &str, aster_id: &str) -> Result<OpeningLookup, String> {
        self.with_conn(|conn| {
            let owner = conn
                .query_row(
                    "SELECT aster_id, unrecorded FROM opened_bootstrap WHERE account_id = ?1 AND record_key = ?2",
                    rusqlite::params![account_id, record_key],
                    |r| {
                        Ok(OpeningOwner {
                            aster_id: r.get(0)?,
                            unrecorded: r.get::<_, i64>(1)? != 0,
                        })
                    },
                )
                .optional()?;
            let unknown_history = owner.is_none() && opening_history_unknown(conn, account_id, record_key, aster_id)?;
            Ok(OpeningLookup { owner, unknown_history })
        })
    }

    pub fn claim_opening(
        &self,
        account_id: &str,
        record_key: &str,
        aster_id: &str,
        vouched: bool,
    ) -> Result<OpeningOwner, String> {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        self.with_conn(|conn| {
            let tx = conn.unchecked_transaction()?;
            let unrecorded = !vouched && opening_history_unknown(&tx, account_id, record_key, aster_id)?;
            tx.execute(
                "INSERT INTO opened_bootstrap (account_id, record_key, aster_id, unrecorded, first_seen) \
                 VALUES (?1, ?2, ?3, ?4, ?5) ON CONFLICT(account_id, record_key) DO NOTHING",
                rusqlite::params![account_id, record_key, aster_id, unrecorded as i64, now],
            )?;
            let owner = tx.query_row(
                "SELECT aster_id, unrecorded FROM opened_bootstrap WHERE account_id = ?1 AND record_key = ?2",
                rusqlite::params![account_id, record_key],
                |r| {
                    Ok(OpeningOwner {
                        aster_id: r.get(0)?,
                        unrecorded: r.get::<_, i64>(1)? != 0,
                    })
                },
            )?;
            tx.commit()?;
            Ok(owner)
        })
    }

    pub fn settle_openings(&self, account_id: &str) -> Result<(), String> {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        self.with_conn(|conn| {
            conn.execute(
                "INSERT INTO opening_record_settled (account_id, settled_at) VALUES (?1, ?2) \
                 ON CONFLICT(account_id) DO NOTHING",
                rusqlite::params![account_id, now],
            )
            .map(|_| ())
        })
    }

    pub fn prune_openings(&self, account_id: &str, kept: usize) -> Result<usize, String> {
        self.with_conn(|conn| {
            let tx = conn.unchecked_transaction()?;
            let count: i64 = tx.query_row(
                "SELECT COUNT(*) FROM opened_bootstrap WHERE account_id = ?1",
                [account_id],
                |r| r.get(0),
            )?;
            let excess = (count as usize).saturating_sub(kept);
            if excess == 0 {
                return Ok(0);
            }
            let evicted: Vec<(String, String, bool)> = {
                let mut stmt = tx.prepare(
                    "SELECT record_key, aster_id, unrecorded FROM opened_bootstrap WHERE account_id = ?1 \
                     ORDER BY first_seen ASC, rowid ASC LIMIT ?2",
                )?;
                let rows = stmt.query_map(rusqlite::params![account_id, excess as i64], |r| {
                    Ok((r.get(0)?, r.get(1)?, r.get::<_, i64>(2)? != 0))
                })?;
                rows.collect::<Result<_, _>>()?
            };
            let (stored_filter, stored_key) = evicted_filter_state(&tx, account_id)?;
            let fresh = stored_filter.is_none() && stored_key.is_none();
            let (mut filter, filter_key) = match usable_filter_state(stored_filter, stored_key) {
                Some(state) => state,
                None => {
                    let mut secret = vec![0u8; EVICTED_FILTER_KEY_LEN];
                    OsRng.fill_bytes(&mut secret);
                    let fill = if fresh { 0u8 } else { 0xffu8 };
                    (vec![fill; EVICTED_FILTER_BYTES], secret)
                }
            };
            for (record_key, aster_id, unrecorded) in &evicted {
                evicted_filter_add(&filter_key, &mut filter, record_key);
                if !unrecorded {
                    evicted_filter_add(&filter_key, &mut filter, &evicted_pair(record_key, aster_id));
                }
                tx.execute(
                    "DELETE FROM opened_bootstrap WHERE account_id = ?1 AND record_key = ?2",
                    rusqlite::params![account_id, record_key],
                )?;
            }
            tx.execute(
                "INSERT INTO opening_record_evicted (account_id, bits) VALUES (?1, ?2) \
                 ON CONFLICT(account_id) DO UPDATE SET bits = excluded.bits",
                rusqlite::params![account_id, filter],
            )?;
            tx.execute(
                "INSERT INTO opening_record_filter_key (account_id, secret) VALUES (?1, ?2) \
                 ON CONFLICT(account_id) DO UPDATE SET secret = excluded.secret",
                rusqlite::params![account_id, filter_key],
            )?;
            tx.commit()?;
            Ok(evicted.len())
        })
    }

    pub(crate) fn remember_bound_copy(&self, account_id: &str, item: &[u8; 32]) -> Result<(), String> {
        self.with_conn(|conn| {
            conn.execute(
                "INSERT INTO message_copy_format (account_id, item_digest) VALUES (?1, ?2)
                 ON CONFLICT(account_id, item_digest) DO NOTHING",
                rusqlite::params![account_id, &item[..]],
            )?;
            Ok(())
        })
    }

    pub(crate) fn has_bound_copy(&self, account_id: &str, item: &[u8; 32]) -> Result<bool, String> {
        self.with_conn(|conn| {
            conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM message_copy_format WHERE account_id = ?1 AND item_digest = ?2)",
                rusqlite::params![account_id, &item[..]],
                |row| row.get(0),
            )
        })
    }

    pub(crate) fn claim_lane_sender(
        &self,
        account_id: &str,
        claim: impl FnOnce(&mut crate::crypto::lane_replay::StoredRecords) -> crate::crypto::lane_replay::Freshness,
    ) -> Result<crate::crypto::lane_replay::Freshness, String> {
        self.with_conn(|conn| {
            let tx = conn.unchecked_transaction()?;
            let before = tx
                .prepare("SELECT sender, record FROM lane_sender_record WHERE account_id = ?1")?
                .query_map([account_id], |row| Ok((row.get(0)?, row.get(1)?)))?
                .collect::<rusqlite::Result<crate::crypto::lane_replay::StoredRecords>>()?;
            let mut after = before.clone();
            let freshness = claim(&mut after);
            for sender in before.keys().filter(|sender| !after.contains_key(*sender)) {
                tx.execute(
                    "DELETE FROM lane_sender_record WHERE account_id = ?1 AND sender = ?2",
                    rusqlite::params![account_id, sender],
                )?;
            }
            for (sender, record) in after.iter().filter(|(sender, record)| before.get(*sender) != Some(*record)) {
                tx.execute(
                    "INSERT INTO lane_sender_record (account_id, sender, record) VALUES (?1, ?2, ?3) \
                     ON CONFLICT(account_id, sender) DO UPDATE SET record = excluded.record",
                    rusqlite::params![account_id, sender, record],
                )?;
            }
            tx.commit()?;
            Ok(freshness)
        })
    }

    pub(crate) fn claim_recovery_copy(
        &self,
        account_id: &str,
        record_key: &[u8; 32],
        aster_id: &str,
    ) -> Result<bool, String> {
        self.with_conn(|conn| {
            let tx = conn.unchecked_transaction()?;
            let inserted = tx.execute(
                "INSERT INTO opened_recovery_copy (account_id, record_key, aster_id) VALUES (?1, ?2, ?3) \
                 ON CONFLICT(account_id, record_key) DO NOTHING",
                rusqlite::params![account_id, &record_key[..], aster_id],
            )?;
            let accepted = if inserted == 1 {
                tx.execute(
                    "DELETE FROM opened_recovery_copy WHERE rowid IN ( \
                     SELECT rowid FROM opened_recovery_copy WHERE account_id = ?1 \
                     ORDER BY rowid DESC LIMIT -1 OFFSET 4096)",
                    [account_id],
                )?;
                true
            } else {
                tx.query_row(
                    "SELECT aster_id = ?3 FROM opened_recovery_copy WHERE account_id = ?1 AND record_key = ?2",
                    rusqlite::params![account_id, &record_key[..], aster_id],
                    |row| row.get::<_, bool>(0),
                )?
            };
            tx.commit()?;
            Ok(accepted)
        })
    }

    pub fn forget_openings(&self) -> Result<(), String> {
        self.with_conn(|conn| {
            let tx = conn.unchecked_transaction()?;
            for table in OPENING_RECORD_TABLES {
                tx.execute_batch(&format!("DELETE FROM {};", table))?;
            }
            tx.commit()
        })
    }

    pub fn note_account_unbound_opening(
        &self,
        pin_id: &str,
        address: &str,
        aster_id: &str,
        received_at: i64,
        kept: usize,
    ) -> Result<Vec<String>, String> {
        self.with_conn(|conn| {
            let floor_at: Option<i64> = conn.query_row(
                "SELECT MIN(floor_at) FROM account_bound_floor WHERE pin_id = ?1 AND floor_at > 0",
                rusqlite::params![pin_id],
                |r| r.get::<_, Option<i64>>(0),
            )?;
            if floor_at.is_some_and(|floor_at| received_at > floor_at) {
                return Ok(vec![aster_id.to_string()]);
            }
            let tracked: bool = conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM account_unbound_opening WHERE pin_id = ?1 AND address = ?2)",
                rusqlite::params![pin_id, address],
                |r| r.get(0),
            )?;
            conn.execute(
                "INSERT INTO account_unbound_opening (pin_id, address, aster_id, received_at) VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT(pin_id, address, aster_id) DO UPDATE SET received_at = excluded.received_at",
                rusqlite::params![pin_id, address, aster_id, received_at],
            )?;
            let mut evicted: Vec<String> = {
                let mut stmt = conn.prepare(
                    "SELECT aster_id FROM account_unbound_opening WHERE pin_id = ?1 AND address = ?2
                     ORDER BY received_at DESC, aster_id DESC LIMIT -1 OFFSET ?3",
                )?;
                let rows = stmt.query_map(rusqlite::params![pin_id, address, kept as i64], |r| r.get::<_, String>(0))?;
                rows.collect::<Result<Vec<String>, _>>()?
            };
            for id in &evicted {
                conn.execute(
                    "DELETE FROM account_unbound_opening WHERE pin_id = ?1 AND address = ?2 AND aster_id = ?3",
                    rusqlite::params![pin_id, address, id],
                )?;
            }
            if !tracked {
                evicted.extend(evict_quietest_unbound_sender(conn, pin_id, address)?);
            }
            Ok(evicted)
        })
    }

    #[cfg(test)]
    pub fn account_unbound_openings_after(
        &self,
        pin_id: &str,
        address: &str,
        floor_at: i64,
    ) -> Result<Vec<String>, String> {
        self.with_conn(|conn| {
            let mut stmt = conn.prepare(
                "SELECT aster_id FROM account_unbound_opening WHERE pin_id = ?1 AND address = ?2 AND received_at > ?3",
            )?;
            let rows = stmt.query_map(rusqlite::params![pin_id, address, floor_at], |r| r.get::<_, String>(0))?;
            rows.collect::<Result<Vec<String>, _>>()
        })
    }

    pub fn forget_account_unbound_opening(&self, pin_id: &str, address: &str, aster_id: &str) -> Result<(), String> {
        self.with_conn(|conn| {
            conn.execute(
                "DELETE FROM account_unbound_opening WHERE pin_id = ?1 AND address = ?2 AND aster_id = ?3",
                rusqlite::params![pin_id, address, aster_id],
            )?;
            Ok(())
        })
    }

    pub fn set_sync_state(&self, key: &str, value: &str) -> Result<(), String> {
        self.with_conn(|conn| {
            conn.execute(
                "INSERT INTO sync_state (key, value) VALUES (?1, ?2)
                 ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                rusqlite::params![key, value],
            )?;
            Ok(())
        })
    }

    pub fn seed_jmap_mailboxes(&self) -> Result<(), String> {
        const SEED: &[(&str, &str, &str, i64)] = &[
            ("mbx_inbox", "Inbox", "inbox", 1),
            ("mbx_archive", "Archive", "archive", 2),
            ("mbx_drafts", "Drafts", "drafts", 3),
            ("mbx_sent", "Sent", "sent", 4),
            ("mbx_trash", "Trash", "trash", 5),
            ("mbx_spam", "Junk", "spam", 6),
        ];
        self.with_conn(|conn| {
            for (id, name, label, order) in SEED {
                conn.execute(
                    "INSERT OR IGNORE INTO jmap_mailbox (id, name, parent_id, role, sort_order, folder_label) VALUES (?1, ?2, NULL, ?3, ?4, ?5)",
                    rusqlite::params![id, name, name.to_lowercase(), order, label],
                )?;
            }
            Ok(())
        })
    }

    pub fn jmap_state_get(&self, ty: &str) -> Result<i64, String> {
        self.with_conn(|conn| {
            let row: Option<i64> = conn
                .query_row(
                    "SELECT counter FROM jmap_state WHERE type = ?1",
                    [ty],
                    |r| r.get::<_, i64>(0),
                )
                .ok();
            Ok(row.unwrap_or(0))
        })
    }

    pub fn jmap_state_bump(&self, ty: &str) -> Result<i64, String> {
        self.with_conn(|conn| {
            conn.execute(
                "INSERT INTO jmap_state (type, counter) VALUES (?1, 1)
                 ON CONFLICT(type) DO UPDATE SET counter = counter + 1",
                [ty],
            )?;
            let new: i64 = conn.query_row(
                "SELECT counter FROM jmap_state WHERE type = ?1",
                [ty],
                |r| r.get(0),
            )?;
            if ty == "Mailbox" {
                let _ = log_mailbox_count_changes_on(conn, new);
            }
            Ok(new)
        })
    }

    pub fn mailbox_counts_by_folder(&self) -> Result<HashMap<String, [u32; 4]>, String> {
        self.with_conn(mailbox_counts_on)
    }

    pub fn jmap_change_log_append(
        &self,
        ty: &str,
        state: i64,
        object_id: &str,
        op: &str,
    ) -> Result<(), String> {
        use std::time::{SystemTime, UNIX_EPOCH};
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0) as i64;
        self.with_conn(|conn| {
            conn.execute(
                "INSERT INTO jmap_change_log (type, state, object_id, op, ts) VALUES (?1, ?2, ?3, ?4, ?5)",
                rusqlite::params![ty, state, object_id, op, now],
            )?;
            let _ = conn.execute(
                "DELETE FROM jmap_change_log WHERE type = ?1 AND seq NOT IN (
                    SELECT seq FROM jmap_change_log WHERE type = ?1 ORDER BY seq DESC LIMIT 10000
                 )",
                [ty],
            );
            Ok(())
        })
    }

    pub fn jmap_changes_since(
        &self,
        ty: &str,
        since: i64,
    ) -> Result<(Vec<(String, String)>, i64, bool, bool), String> {
        self.jmap_changes_since_limited(ty, since, 500)
    }

    pub fn jmap_changes_since_limited(
        &self,
        ty: &str,
        since: i64,
        max_changes: usize,
    ) -> Result<(Vec<(String, String)>, i64, bool, bool), String> {
        let max_changes = max_changes.clamp(1, 500);
        self.with_conn(|conn| {
            let oldest: Option<i64> = conn
                .query_row(
                    "SELECT MIN(state) FROM jmap_change_log WHERE type = ?1",
                    [ty],
                    |r| r.get(0),
                )
                .ok()
                .flatten();
            let floor: Option<i64> = conn
                .query_row(
                    "SELECT CAST(value AS INTEGER) FROM sync_state WHERE key = ?1",
                    [format!("{}{}", JMAP_FLOOR_PREFIX, ty)],
                    |r| r.get(0),
                )
                .optional()?;
            let too_old = oldest.is_some_and(|o| since < o - 1) || floor.is_some_and(|f| since < f);
            if too_old {
                return Ok((Vec::new(), since, true, false));
            }
            let mut stmt = conn.prepare(
                "SELECT object_id, op, state FROM jmap_change_log
                 WHERE type = ?1 AND state > ?2
                 ORDER BY seq ASC",
            )?;
            let rows = stmt
                .query_map(rusqlite::params![ty, since], |r| {
                    Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, i64>(2)?))
                })?
                .collect::<std::result::Result<Vec<_>, _>>()?;
            let mut keep = rows.len().min(max_changes);
            let has_more = rows.len() > keep;
            if has_more {
                while keep > 0 && rows[keep - 1].2 == rows[keep].2 {
                    keep -= 1;
                }
                if keep == 0 {
                    return Ok((Vec::new(), since, true, false));
                }
            }
            let has_more = rows.len() > keep;
            let rows: Vec<_> = rows.into_iter().take(keep).collect();
            let new_state = rows.last().map(|(_, _, s)| *s).unwrap_or(since);
            let entries = rows.into_iter().map(|(id, op, _)| (id, op)).collect();
            Ok((entries, new_state, false, has_more))
        })
    }

    pub fn jmap_submission_put(&self, row: &JmapSubmissionRow) -> Result<(), String> {
        self.with_conn(|conn| {
            conn.execute(
                "INSERT OR REPLACE INTO jmap_submission
                 (id, email_id, thread_id, identity_id, envelope, send_at, undo_status)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                rusqlite::params![
                    row.id,
                    row.email_id,
                    row.thread_id,
                    row.identity_id,
                    row.envelope,
                    row.send_at,
                    row.undo_status
                ],
            )?;
            Ok(())
        })
    }

    pub fn jmap_submission_list(&self) -> Result<Vec<JmapSubmissionRow>, String> {
        self.with_conn(|conn| {
            let mut stmt = conn.prepare(
                "SELECT id, email_id, thread_id, identity_id, envelope, send_at, undo_status
                 FROM jmap_submission ORDER BY rowid",
            )?;
            let rows = stmt
                .query_map([], jmap_submission_from_row)?
                .collect::<std::result::Result<Vec<_>, _>>()?;
            Ok(rows)
        })
    }

    pub fn jmap_submission_get(&self, id: &str) -> Result<Option<JmapSubmissionRow>, String> {
        self.with_conn(|conn| {
            conn.query_row(
                "SELECT id, email_id, thread_id, identity_id, envelope, send_at, undo_status
                 FROM jmap_submission WHERE id = ?1",
                [id],
                jmap_submission_from_row,
            )
            .optional()
        })
    }

    pub fn jmap_submission_prune(&self, keep: usize) -> Result<Vec<String>, String> {
        self.with_conn(|conn| {
            let tx = conn.unchecked_transaction()?;
            let ids = {
                let mut stmt = tx.prepare(
                    "SELECT id FROM jmap_submission
                     WHERE undo_status = 'final'
                       AND rowid NOT IN (SELECT rowid FROM jmap_submission ORDER BY rowid DESC LIMIT ?1)
                     ORDER BY rowid",
                )?;
                let rows = stmt.query_map([keep as i64], |r| r.get::<_, String>(0))?;
                rows.collect::<std::result::Result<Vec<_>, _>>()?
            };
            for id in &ids {
                tx.execute("DELETE FROM jmap_submission WHERE id = ?1", [id])?;
            }
            tx.commit()?;
            Ok(ids)
        })
    }

    pub fn jmap_submission_delete(&self, id: &str) -> Result<bool, String> {
        self.with_conn(|conn| Ok(conn.execute("DELETE FROM jmap_submission WHERE id = ?1", [id])? > 0))
    }

    pub fn jmap_blob_put(
        &self,
        blob_id: &str,
        data: &[u8],
        content_type: Option<&str>,
    ) -> Result<(), String> {
        use std::time::{SystemTime, UNIX_EPOCH};
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0) as i64;
        self.with_conn(|conn| {
            conn.execute(
                "INSERT OR IGNORE INTO jmap_blob (blob_id, data, content_type, size, created_ts) VALUES (?1, ?2, ?3, ?4, ?5)",
                rusqlite::params![blob_id, data, content_type, data.len() as i64, now],
            )?;
            Ok(())
        })
    }

    pub fn jmap_blob_gc(&self, older_than_secs: i64) -> Result<usize, String> {
        use std::time::{SystemTime, UNIX_EPOCH};
        let cutoff = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0)
            .saturating_sub(older_than_secs);
        self.with_conn(|conn| {
            let n = conn.execute(
                "DELETE FROM jmap_blob WHERE created_ts < ?1",
                [cutoff],
            )?;
            Ok(n)
        })
    }

    pub fn replay_check_and_record(
        &self,
        aster_id: &str,
        envelope_nonce: &str,
    ) -> Result<bool, String> {
        use std::time::{SystemTime, UNIX_EPOCH};
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        use rusqlite::OptionalExtension;
        self.with_conn(|conn| {
            let existing: Option<String> = conn
                .query_row(
                    "SELECT nonce FROM envelope_nonces WHERE aster_id = ?1",
                    [aster_id],
                    |r| r.get::<_, String>(0),
                )
                .optional()?;
            if let Some(prev) = existing {
                if prev != envelope_nonce {
                    let superseded: i64 = conn.query_row(
                        "SELECT COUNT(*) FROM envelope_nonce_superseded WHERE aster_id = ?1 AND nonce = ?2",
                        rusqlite::params![aster_id, envelope_nonce],
                        |r| r.get(0),
                    )?;
                    if superseded > 0 {
                        return Ok(false);
                    }
                    conn.execute(
                        "INSERT OR IGNORE INTO envelope_nonce_superseded (aster_id, nonce) VALUES (?1, ?2)",
                        rusqlite::params![aster_id, prev],
                    )?;
                    conn.execute(
                        "UPDATE envelope_nonces SET nonce = ?2, first_seen = ?3 WHERE aster_id = ?1",
                        rusqlite::params![aster_id, envelope_nonce, now],
                    )?;
                }
                return Ok(true);
            }
            conn.execute(
                "INSERT INTO envelope_nonces (aster_id, nonce, first_seen) VALUES (?1, ?2, ?3)",
                rusqlite::params![aster_id, envelope_nonce, now],
            )?;
            let _ = prune_envelope_nonces(conn, ENVELOPE_NONCES_KEPT, ENVELOPE_NONCES_SLACK);
            Ok(true)
        })
    }

    pub fn recipient_pin_get(
        &self,
        pin_id: &str,
    ) -> Result<Option<crate::crypto::recipient_trust::RecipientPin>, String> {
        self.with_conn(|conn| read_pin_row(conn, pin_id))
    }

    pub fn recipient_pin_first(
        &self,
        pin_ids: &[String],
    ) -> Result<Option<crate::crypto::recipient_trust::RecipientPin>, String> {
        for pin_id in pin_ids {
            if let Some(pin) = self.recipient_pin_get(pin_id)? {
                return Ok(Some(pin));
            }
        }
        Ok(None)
    }

    pub fn recipient_pin_put(
        &self,
        pin_id: &str,
        pin: &crate::crypto::recipient_trust::RecipientPin,
    ) -> Result<(), String> {
        let now = pin_write_time();
        self.with_conn(|conn| write_pin_row(conn, pin_id, pin, now))
    }

    pub fn recipient_pin_swap(
        &self,
        pin_id: &str,
        expected: Option<&crate::crypto::recipient_trust::RecipientPin>,
        pin: &crate::crypto::recipient_trust::RecipientPin,
    ) -> Result<bool, String> {
        self.recipient_pins_commit(&[crate::crypto::recipient_trust::PinWrite {
            id: pin_id.to_string(),
            expected: expected.cloned(),
            pin: Some(pin.clone()),
        }])
    }

    pub fn recipient_pins_commit(
        &self,
        writes: &[crate::crypto::recipient_trust::PinWrite],
    ) -> Result<bool, String> {
        let now = pin_write_time();
        self.with_conn(|conn| {
            let tx = conn.unchecked_transaction()?;
            for write in writes {
                if read_pin_row(&tx, &write.id)? != write.expected {
                    return Ok(false);
                }
            }
            for write in writes {
                if let Some(pin) = &write.pin {
                    write_pin_row(&tx, &write.id, pin, now)?;
                }
            }
            tx.commit()?;
            Ok(true)
        })
    }

    pub fn recipient_pin_unverified_notice_marks(&self) -> Result<Vec<String>, String> {
        self.with_conn(|conn| {
            Ok(read_pending_notices(conn)?
                .into_iter()
                .map(|(_, mark)| mark)
                .collect())
        })
    }

    pub fn recipient_pin_dismiss_unverified_notice(&self, shown_marks: &[String]) -> Result<(), String> {
        let shown: std::collections::HashSet<&str> = shown_marks.iter().map(String::as_str).collect();
        self.with_conn(|conn| {
            let tx = conn.unchecked_transaction()?;
            for (pin_id, mark) in read_pending_notices(&tx)? {
                if shown.contains(mark.as_str()) {
                    tx.execute(
                        "UPDATE recipient_key_pin SET unverified_notice = ?1 WHERE pin_id = ?2",
                        rusqlite::params![
                            crate::crypto::recipient_trust::UNVERIFIED_NOTICE_SHOWN,
                            pin_id
                        ],
                    )?;
                }
            }
            tx.commit()
        })
    }

    pub fn jmap_blob_size(&self, blob_id: &str) -> Result<Option<i64>, String> {
        self.with_conn(|conn| {
            conn.query_row(
                "SELECT size FROM jmap_blob WHERE blob_id = ?1",
                [blob_id],
                |r| r.get::<_, i64>(0),
            )
            .map(Some)
            .or_else(|e| {
                if matches!(e, rusqlite::Error::QueryReturnedNoRows) {
                    Ok(None)
                } else {
                    Err(e)
                }
            })
        })
    }

    pub fn jmap_blob_get(&self, blob_id: &str) -> Result<Option<(Vec<u8>, Option<String>)>, String> {
        self.with_conn(|conn| {
            conn.query_row(
                "SELECT data, content_type FROM jmap_blob WHERE blob_id = ?1",
                [blob_id],
                |r| Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, Option<String>>(1)?)),
            )
            .map(Some)
            .or_else(|e| {
                if matches!(e, rusqlite::Error::QueryReturnedNoRows) {
                    Ok(None)
                } else {
                    Err(e)
                }
            })
        })
    }

    pub fn list_jmap_mailboxes(&self) -> Result<Vec<JmapMailboxRow>, String> {
        let mut rows = self.with_conn(|conn| {
            let mut stmt = conn.prepare(
                "SELECT id, name, parent_id, role, sort_order, folder_label FROM jmap_mailbox ORDER BY sort_order",
            )?;
            let rows = stmt
                .query_map([], |r| {
                    Ok(JmapMailboxRow {
                        id: r.get(0)?,
                        name: r.get(1)?,
                        parent_id: r.get(2)?,
                        role: r.get(3)?,
                        sort_order: r.get::<_, i64>(4)? as i32,
                        folder_label: r.get(5)?,
                    })
                })?
                .collect::<std::result::Result<Vec<_>, _>>()?;
            Ok(rows)
        })?;
        let custom = self.list_custom_folders()?;
        rows.extend(crate::folders::jmap_rows(&crate::folders::build_tree(&custom)));
        Ok(rows)
    }

    pub fn list_custom_folders(&self) -> Result<Vec<CustomFolder>, String> {
        self.with_conn(|conn| {
            let mut stmt = conn.prepare(
                "SELECT label_token, server_id, name, parent_token, sort_order, created_at
                 FROM custom_folder ORDER BY label_token",
            )?;
            let rows = stmt
                .query_map([], |r| {
                    Ok(CustomFolder {
                        label_token: r.get(0)?,
                        server_id: r.get(1)?,
                        name: r.get(2)?,
                        parent_token: r.get(3)?,
                        sort_order: r.get(4)?,
                        created_at: r.get(5)?,
                    })
                })?
                .collect::<std::result::Result<Vec<_>, _>>()?;
            Ok(rows)
        })
    }

    pub fn replace_custom_folders(&self, folders: &[CustomFolder]) -> Result<bool, String> {
        let mut incoming: Vec<CustomFolder> = folders.to_vec();
        incoming.sort_by(|a, b| a.label_token.cmp(&b.label_token));
        incoming.dedup_by(|a, b| a.label_token == b.label_token);
        if self.list_custom_folders()? == incoming {
            return Ok(false);
        }
        self.with_conn(|conn| {
            let tx = conn.unchecked_transaction()?;
            tx.execute("DELETE FROM custom_folder", [])?;
            for f in &incoming {
                tx.execute(
                    "INSERT INTO custom_folder (label_token, server_id, name, parent_token, sort_order, created_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                    rusqlite::params![f.label_token, f.server_id, f.name, f.parent_token, f.sort_order, f.created_at],
                )?;
            }
            tx.commit()?;
            Ok(true)
        })
    }

    pub fn upsert_custom_folder(&self, folder: &CustomFolder) -> Result<(), String> {
        self.with_conn(|conn| {
            conn.execute(
                "INSERT INTO custom_folder (label_token, server_id, name, parent_token, sort_order, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                 ON CONFLICT(label_token) DO UPDATE SET
                    server_id = excluded.server_id,
                    name = excluded.name,
                    parent_token = excluded.parent_token,
                    sort_order = excluded.sort_order,
                    created_at = excluded.created_at",
                rusqlite::params![
                    folder.label_token,
                    folder.server_id,
                    folder.name,
                    folder.parent_token,
                    folder.sort_order,
                    folder.created_at
                ],
            )?;
            Ok(())
        })
    }

    pub fn delete_custom_folder(&self, label_token: &str) -> Result<(), String> {
        self.with_conn(|conn| {
            let tx = conn.unchecked_transaction()?;
            tx.execute("DELETE FROM custom_folder WHERE label_token = ?1", [label_token])?;
            tx.execute(
                "UPDATE custom_folder SET parent_token = NULL WHERE parent_token = ?1",
                [label_token],
            )?;
            tx.commit()?;
            Ok(())
        })
    }

    pub fn message_ids_in_folder(&self, folder: &str) -> Result<Vec<String>, String> {
        self.with_conn(|conn| {
            let mut stmt = conn.prepare("SELECT aster_id FROM message_cache WHERE folder = ?1")?;
            let ids = stmt.query_map([folder], |r| r.get(0))?.collect();
            ids
        })
    }

    pub fn relocate_folder_messages(&self, from: &str, to: &str) -> Result<Vec<String>, String> {
        let ids = self.with_conn(|conn| {
            let tx = conn.unchecked_transaction()?;
            let ids = {
                let mut stmt = tx.prepare("SELECT aster_id FROM message_cache WHERE folder = ?1")?;
                let ids = stmt
                    .query_map([from], |r| r.get::<_, String>(0))?
                    .collect::<std::result::Result<Vec<_>, _>>()?;
                ids
            };
            tx.execute(
                "UPDATE message_cache SET folder = ?2 WHERE folder = ?1",
                rusqlite::params![from, to],
            )?;
            tx.execute("DELETE FROM uid_map WHERE folder = ?1", [from])?;
            tx.commit()?;
            Ok(ids)
        })?;
        for id in &ids {
            self.assign_uid_if_missing(to, id)?;
        }
        Ok(ids)
    }

    pub fn recache_messages_without_message_id(&self) -> Result<usize, String> {
        self.with_conn(|conn| {
            let changed = conn.execute(
                "UPDATE message_cache SET body_cached = 0
                 WHERE body_cached = 1
                   AND (message_id IS NULL OR message_id = '')
                   AND (raw_headers IS NULL
                        OR NOT json_valid(raw_headers)
                        OR json_extract(raw_headers, '$.message_id') IS NULL)",
                [],
            )?;
            Ok(changed)
        })
    }

    pub fn update_message_thread_and_msgid(
        &self,
        aster_id: &str,
        thread_id: Option<&str>,
        message_id: Option<&str>,
    ) -> Result<(), String> {
        self.with_conn(|conn| {
            conn.execute(
                "UPDATE message_cache SET thread_id = COALESCE(?2, thread_id), message_id = COALESCE(?3, message_id) WHERE aster_id = ?1",
                rusqlite::params![aster_id, thread_id, message_id],
            )?;
            refresh_thread_keys_on(conn, aster_id)?;
            Ok(())
        })
    }

    pub fn find_aster_id_by_message_id(&self, message_id: &str) -> Option<String> {
        let bare = message_id.trim().trim_matches(&['<', '>'][..]).trim().to_string();
        if bare.is_empty() {
            return None;
        }
        let angled = format!("<{}>", bare);
        self.with_conn(|conn| {
            let by_column = conn
                .query_row(
                    "SELECT aster_id FROM message_cache WHERE message_id IN (?1, ?2) ORDER BY folder = 'drafts' LIMIT 1",
                    rusqlite::params![bare, angled],
                    |row| row.get::<_, String>(0),
                )
                .ok();
            if by_column.is_some() {
                return Ok(by_column);
            }
            Ok(conn
                .query_row(
                    "SELECT aster_id FROM message_cache
                     WHERE message_id IS NULL AND raw_headers IS NOT NULL
                       AND CASE WHEN json_valid(raw_headers) THEN json_extract(raw_headers, '$.message_id') END IN (?1, ?2)
                     ORDER BY folder = 'drafts' LIMIT 1",
                    rusqlite::params![bare, angled],
                    |row| row.get::<_, String>(0),
                )
                .ok())
        })
        .ok()
        .flatten()
    }

    pub fn find_uid_by_message_id_in_folder(&self, folder: &str, message_id: &str) -> Option<u32> {
        self.find_in_folder_by_message_id(folder, message_id).map(|(_, uid)| uid)
    }

    pub fn find_in_folder_by_message_id(&self, folder: &str, message_id: &str) -> Option<(String, u32)> {
        let bare = message_id.trim().trim_matches(&['<', '>'][..]).trim().to_string();
        if bare.is_empty() {
            return None;
        }
        let angled = format!("<{}>", bare);
        self.with_conn(|conn| {
            Ok(conn
                .query_row(
                    "SELECT m.aster_id, u.imap_uid FROM message_cache m
                     JOIN uid_map u ON u.aster_id = m.aster_id AND u.folder = m.folder
                     WHERE m.folder = ?1
                       AND COALESCE(
                             m.message_id,
                             CASE WHEN m.raw_headers IS NOT NULL AND json_valid(m.raw_headers)
                                  THEN json_extract(m.raw_headers, '$.message_id') END
                           ) IN (?2, ?3)
                     ORDER BY u.imap_uid LIMIT 1",
                    rusqlite::params![folder, bare, angled],
                    |row| Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?)),
                )
                .ok())
        })
        .ok()
        .flatten()
        .and_then(|(aster_id, uid)| Some((aster_id, u32::try_from(uid).ok()?)))
    }

    pub fn repair_cache(&self) -> Result<(), String> {
        self.with_conn(|conn| {
            let tx = conn.unchecked_transaction()?;
            tx.execute_batch(
                "DELETE FROM message_thread_key;
                 DELETE FROM message_cache;
                 DELETE FROM message_attachment;
                 DELETE FROM message_fts;
                 DELETE FROM jmap_change_log;
                 DELETE FROM jmap_blob;
                 DELETE FROM jmap_submission;
                 DELETE FROM uid_map;
                 DELETE FROM envelope_nonces;
                 DELETE FROM envelope_nonce_superseded;
                 DELETE FROM account_unbound_opening;
                 DELETE FROM system_message;
                 DELETE FROM server_echo;
                 DELETE FROM sync_state WHERE key NOT IN ('cache_owner', 'cache_pairing');",
            )?;
            tx.execute_batch(history::HISTORY_CLEAR_SQL)?;
            for ty in JMAP_STATE_TYPES {
                tx.execute("INSERT OR IGNORE INTO jmap_state (type, counter) VALUES (?1, 0)", [ty])?;
            }
            tx.execute("UPDATE jmap_state SET counter = counter + 1", [])?;
            tx.execute(
                "INSERT INTO sync_state (key, value) SELECT ?1 || type, CAST(counter AS TEXT) FROM jmap_state",
                [JMAP_FLOOR_PREFIX],
            )?;
            tx.commit()
        })
    }

    pub fn repair_threads(&self) -> Result<usize, String> {
        self.with_conn(|conn| {
            let tx = conn.unchecked_transaction()?;
            let moved = regroup_threads_on(&tx)?;
            tx.commit()?;
            Ok(moved)
        })
    }

    pub fn clear_user_data(&self) -> Result<(), String> {
        let result = self.with_conn(|conn| {
            conn.execute_batch(
                "DELETE FROM message_thread_key;
                 DELETE FROM message_cache;
                 DELETE FROM system_message;
                 DELETE FROM server_echo;
                 DELETE FROM message_keywords;
                 DELETE FROM message_tag;
                 DELETE FROM custom_tag;
                 DELETE FROM custom_tag_alias;
                 DELETE FROM builtin_tag_slot;
                 DELETE FROM message_attachment;
                 DELETE FROM message_fts;
                 DELETE FROM uid_map;
                 DELETE FROM app_passwords;
                 DELETE FROM sync_state;
                 DELETE FROM jmap_state;
                 DELETE FROM jmap_change_log;
                 DELETE FROM jmap_blob;
                 DELETE FROM jmap_submission;
                 DELETE FROM envelope_nonces;
                 DELETE FROM envelope_nonce_superseded;
                 DELETE FROM outbox;
                 DELETE FROM pending_flag_push;
                 DELETE FROM mcp_app;
                 DELETE FROM mcp_block;
                 DELETE FROM mcp_allowed;
                 DELETE FROM mcp_activity;
                 DELETE FROM mcp_setting; DELETE FROM mcp_scheduled;",
            )?;
            conn.execute_batch(history::HISTORY_CLEAR_SQL)?;
            Ok(())
        });
        self.app_password_cache.clear();
        result
    }

    pub fn db_stats(&self) -> Result<(i64, i64, Option<String>), String> {
        self.with_conn(|conn| {
            let messages: i64 = conn
                .query_row("SELECT COUNT(*) FROM message_cache", [], |r| r.get(0))
                .unwrap_or(0);
            let passwords: i64 = conn
                .query_row("SELECT COUNT(*) FROM app_passwords", [], |r| r.get(0))
                .unwrap_or(0);
            let last_sync: Option<String> = conn
                .query_row(
                    "SELECT value FROM sync_state WHERE key = 'last_sync_ts'",
                    [],
                    |r| r.get::<_, String>(0),
                )
                .ok();
            Ok((messages, passwords, last_sync))
        })
    }

    pub fn get_cached_message(&self, aster_id: &str) -> Result<Option<CachedMessage>, String> {
        self.with_conn(|conn| {
            conn.query_row(
                "SELECT m.aster_id, m.folder, m.subject, m.sender, m.recipients, m.date, m.size, m.flags, m.body_text, m.raw_headers, COALESCE(u.imap_uid, 0), m.thread_id, m.attachments_state
                 FROM message_cache m LEFT JOIN uid_map u ON u.aster_id = m.aster_id AND u.folder = m.folder
                 WHERE m.aster_id = ?1",
                [aster_id],
                |row| Ok(CachedMessage {
                    aster_id: row.get(0)?,
                    folder: row.get(1)?,
                    subject: row.get(2)?,
                    sender: row.get(3)?,
                    recipients: row.get(4)?,
                    date: row.get(5)?,
                    size: row.get(6)?,
                    flags: row.get(7)?,
                    body_text: row.get(8)?,
                    raw_headers: row.get(9)?,
                    imap_uid: row.get::<_, i64>(10)? as u32,
                    thread_id: row.get(11)?,
                    attachments_state: row.get(12)?,
                }),
            )
            .map(Some)
            .or_else(|e| if matches!(e, rusqlite::Error::QueryReturnedNoRows) { Ok(None) } else { Err(e) })
        })
    }

    pub fn get_cached_messages(
        &self,
        aster_ids: &[String],
        with_body: bool,
    ) -> Result<HashMap<String, CachedMessage>, String> {
        let body_col = if with_body { "m.body_text" } else { "NULL" };
        self.with_conn(|conn| {
            let mut out = HashMap::new();
            for chunk in unique_ids(aster_ids).chunks(SQL_IN_CHUNK) {
                let sql = format!(
                    "SELECT m.aster_id, m.folder, m.subject, m.sender, m.recipients, m.date, m.size, m.flags, {}, m.raw_headers, COALESCE(u.imap_uid, 0), m.thread_id, m.attachments_state
                     FROM message_cache m LEFT JOIN uid_map u ON u.aster_id = m.aster_id AND u.folder = m.folder
                     WHERE m.aster_id IN ({})",
                    body_col,
                    sql_placeholders(chunk.len()),
                );
                let mut stmt = conn.prepare(&sql)?;
                let rows = stmt.query_map(rusqlite::params_from_iter(chunk), |row| {
                    Ok(CachedMessage {
                        aster_id: row.get(0)?,
                        folder: row.get(1)?,
                        subject: row.get(2)?,
                        sender: row.get(3)?,
                        recipients: row.get(4)?,
                        date: row.get(5)?,
                        size: row.get(6)?,
                        flags: row.get(7)?,
                        body_text: row.get(8)?,
                        raw_headers: row.get(9)?,
                        imap_uid: row.get::<_, i64>(10)? as u32,
                        thread_id: row.get(11)?,
                        attachments_state: row.get(12)?,
                    })
                })?;
                for r in rows {
                    let m = r?;
                    out.insert(m.aster_id.clone(), m);
                }
            }
            Ok(out)
        })
    }

}

const SQL_IN_CHUNK: usize = 500;

const ENVELOPE_NONCES_KEPT: i64 = 50_000;
const ENVELOPE_NONCES_SLACK: i64 = 1_024;
const ENVELOPE_NONCES_SPAN_SQL: &str = "SELECT COALESCE(
    (SELECT MAX(rowid) FROM envelope_nonces) - (SELECT MIN(rowid) FROM envelope_nonces),
    0
)";

fn prune_envelope_nonces(conn: &Connection, kept: i64, slack: i64) -> rusqlite::Result<usize> {
    let span: i64 = conn.query_row(ENVELOPE_NONCES_SPAN_SQL, [], |r| r.get(0))?;
    if span < kept + slack {
        return Ok(0);
    }
    let pruned = conn.execute(
        "DELETE FROM envelope_nonces WHERE rowid <= (
            SELECT rowid FROM envelope_nonces ORDER BY rowid DESC LIMIT 1 OFFSET ?1
         )",
        [kept],
    )?;
    conn.execute(
        "DELETE FROM envelope_nonce_superseded
         WHERE aster_id NOT IN (SELECT aster_id FROM envelope_nonces)",
        [],
    )?;
    Ok(pruned)
}

fn sql_text_literal(s: &str) -> String {
    format!("'{}'", s.replace('\'', "''"))
}

fn body_is_predicate(body_text: &str) -> String {
    format!("body_cached = 1 AND body_text = {}", sql_text_literal(body_text))
}

fn sealed_body_predicate() -> String {
    format!(
        "body_cached = 1 AND body_text IN ({}, {})",
        sql_text_literal(crate::sync::poller::RATCHET_PLACEHOLDER),
        sql_text_literal(crate::sync::poller::EARLIER_RATCHET_PLACEHOLDER),
    )
}

fn body_starts_with_predicate(marker: &str) -> String {
    format!(
        "body_cached = 1 AND instr(substr(body_text, 1, 64), {}) > 0",
        sql_text_literal(marker)
    )
}

fn sql_placeholders(n: usize) -> String {
    vec!["?"; n].join(",")
}

fn unique_ids(ids: &[String]) -> Vec<&str> {
    let mut seen = std::collections::HashSet::new();
    ids.iter().map(String::as_str).filter(|id| seen.insert(*id)).collect()
}

#[derive(Debug, Clone)]
pub struct OutboxRow {
    pub id: i64,
    pub raw_mime: Vec<u8>,
    pub envelope_from: String,
    pub envelope_to: String,
    pub queued_at: i64,
    pub attempts: i64,
    pub last_attempt_at: Option<i64>,
    pub last_error: Option<String>,
    pub status: String,
    pub app_id: Option<String>,
    pub needs_automatic: bool,
    pub retried_at: Option<i64>,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct OutboxStats {
    pub pending: i64,
    pub failed: i64,
    pub sent_24h: i64,
}

impl Database {
    pub fn outbox_insert(
        &self,
        raw_mime: &[u8],
        envelope_from: &str,
        envelope_to: &str,
    ) -> Result<i64, String> {
        self.outbox_insert_for(raw_mime, envelope_from, envelope_to, None, false)
    }

    pub fn outbox_insert_for(
        &self,
        raw_mime: &[u8],
        envelope_from: &str,
        envelope_to: &str,
        app_id: Option<&str>,
        needs_automatic: bool,
    ) -> Result<i64, String> {
        use std::time::{SystemTime, UNIX_EPOCH};
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        self.with_conn(|conn| {
            conn.execute(
                "INSERT INTO outbox (raw_mime, envelope_from, envelope_to, queued_at, attempts, status, app_id, needs_automatic)
                 VALUES (?1, ?2, ?3, ?4, 0, 'pending', ?5, ?6)",
                rusqlite::params![raw_mime, envelope_from, envelope_to, now, app_id, needs_automatic],
            )?;
            Ok(conn.last_insert_rowid())
        })
    }

    pub fn outbox_pending_count(&self) -> Result<usize, String> {
        self.with_conn(|conn| {
            conn.query_row(
                "SELECT COUNT(*) FROM outbox WHERE status IN ('pending','failed','sending')",
                [],
                |r| r.get::<_, i64>(0),
            )
            .map(|n| n.max(0) as usize)
        })
    }

    pub fn outbox_list_pending(&self) -> Result<Vec<OutboxRow>, String> {
        self.with_conn(|conn| {
            let mut stmt = conn.prepare(
                "SELECT id, raw_mime, envelope_from, envelope_to, queued_at, attempts, last_attempt_at, last_error, status, app_id, needs_automatic, retried_at
                 FROM outbox
                 WHERE status IN ('pending','failed','sending')
                 ORDER BY queued_at ASC",
            )?;
            let rows = stmt.query_map([], |r| {
                Ok(OutboxRow {
                    id: r.get(0)?,
                    raw_mime: r.get(1)?,
                    envelope_from: r.get(2)?,
                    envelope_to: r.get(3)?,
                    queued_at: r.get(4)?,
                    attempts: r.get(5)?,
                    last_attempt_at: r.get(6)?,
                    last_error: r.get(7)?,
                    status: r.get(8)?,
                    app_id: r.get(9)?,
                    needs_automatic: r.get(10)?,
                    retried_at: r.get(11)?,
                })
            })?;
            let mut out = Vec::new();
            for r in rows {
                out.push(r?);
            }
            Ok(out)
        })
    }

    pub fn outbox_get(&self, id: i64) -> Result<Option<OutboxRow>, String> {
        self.with_conn(|conn| {
            conn.query_row(
                "SELECT id, raw_mime, envelope_from, envelope_to, queued_at, attempts, last_attempt_at, last_error, status, app_id, needs_automatic, retried_at
                 FROM outbox WHERE id = ?1",
                [id],
                |r| Ok(OutboxRow {
                    id: r.get(0)?,
                    raw_mime: r.get(1)?,
                    envelope_from: r.get(2)?,
                    envelope_to: r.get(3)?,
                    queued_at: r.get(4)?,
                    attempts: r.get(5)?,
                    last_attempt_at: r.get(6)?,
                    last_error: r.get(7)?,
                    status: r.get(8)?,
                    app_id: r.get(9)?,
                    needs_automatic: r.get(10)?,
                    retried_at: r.get(11)?,
                }),
            )
            .map(Some)
            .or_else(|e| if matches!(e, rusqlite::Error::QueryReturnedNoRows) { Ok(None) } else { Err(e) })
        })
    }

    pub fn outbox_mark_sending(&self, id: i64, retried_at: Option<i64>) -> Result<usize, String> {
        use std::time::{SystemTime, UNIX_EPOCH};
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        self.with_conn(|conn| {
            let n = conn.execute(
                "UPDATE outbox SET retried_at = COALESCE(?3, retried_at), status = 'sending', last_attempt_at = ?2
                 WHERE id = ?1 AND (status = 'pending' OR (status = 'failed' AND (?3 IS NOT NULL OR app_id IS NULL)))",
                rusqlite::params![id, now, retried_at],
            )?;
            Ok(n)
        })
    }

    pub fn outbox_reset_stale_sending(&self, older_than_secs: i64) -> Result<usize, String> {
        use std::time::{SystemTime, UNIX_EPOCH};
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        let cutoff = now - older_than_secs;
        self.with_conn(|conn| {
            let n = conn.execute(
                "UPDATE outbox SET status = 'pending' WHERE status = 'sending' AND (COALESCE(last_attempt_at, queued_at) <= ?1 OR COALESCE(last_attempt_at, queued_at) > ?2)",
                [cutoff, now],
            )?;
            Ok(n)
        })
    }

    pub fn outbox_mark_sent(&self, id: i64) -> Result<(), String> {
        use std::time::{SystemTime, UNIX_EPOCH};
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        self.with_conn(|conn| {
            conn.execute(
                "UPDATE outbox SET status = 'sent', last_attempt_at = ?2, last_error = NULL WHERE id = ?1",
                rusqlite::params![id, now],
            )?;
            Ok(())
        })
    }

    pub fn outbox_mark_failed(&self, id: i64, err: &str) -> Result<(), String> {
        use std::time::{SystemTime, UNIX_EPOCH};
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        let truncated: String = err.chars().take(512).collect();
        self.with_conn(|conn| {
            conn.execute(
                "UPDATE outbox SET status = 'failed', last_attempt_at = ?2, last_error = ?3 WHERE id = ?1",
                rusqlite::params![id, now, truncated],
            )?;
            Ok(())
        })
    }

    pub fn outbox_try_later(&self, id: i64, attempts: i64, err: &str) -> Result<(), String> {
        use std::time::{SystemTime, UNIX_EPOCH};
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        let truncated: String = err.chars().take(512).collect();
        self.with_conn(|conn| {
            conn.execute(
                "UPDATE outbox SET attempts = ?4, last_attempt_at = ?2, last_error = ?3, status = 'pending' WHERE id = ?1",
                rusqlite::params![id, now, truncated, attempts],
            )?;
            Ok(())
        })
    }

    pub fn outbox_stats(&self) -> Result<OutboxStats, String> {
        use std::time::{SystemTime, UNIX_EPOCH};
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        let cutoff = now - 86400;
        self.with_conn(|conn| {
            let pending: i64 = conn.query_row(
                "SELECT COUNT(*) FROM outbox WHERE status IN ('pending','sending')",
                [],
                |r| r.get(0),
            ).unwrap_or(0);
            let failed: i64 = conn.query_row(
                "SELECT COUNT(*) FROM outbox WHERE status = 'failed'",
                [],
                |r| r.get(0),
            ).unwrap_or(0);
            let sent_24h: i64 = conn.query_row(
                "SELECT COUNT(*) FROM outbox WHERE status = 'sent' AND last_attempt_at >= ?1",
                [cutoff],
                |r| r.get(0),
            ).unwrap_or(0);
            Ok(OutboxStats { pending, failed, sent_24h })
        })
    }

    pub fn jmap_record_sync_batch(&self, ty: &str, ids: &[&str]) -> Result<i64, String> {
        self.jmap_record_batch(ty, ids, "created")
    }

    pub fn jmap_record_destroyed_batch(&self, ty: &str, ids: &[&str]) -> Result<i64, String> {
        self.jmap_record_batch(ty, ids, "destroyed")
    }

    pub fn jmap_record_updated_batch(&self, ty: &str, ids: &[&str]) -> Result<i64, String> {
        self.jmap_record_batch(ty, ids, "updated")
    }

    fn jmap_record_batch(&self, ty: &str, ids: &[&str], op: &str) -> Result<i64, String> {
        self.with_conn(|conn| record_jmap_changes_on(conn, ty, ids, op))
    }

    pub fn replace_message_attachments(
        &self,
        aster_id: &str,
        attachments: &[CachedAttachment],
    ) -> Result<(), String> {
        self.replace_message_attachments_if(aster_id, attachments, |_| true).map(|_| ())
    }

    pub fn replace_message_attachments_if(
        &self,
        aster_id: &str,
        attachments: &[CachedAttachment],
        still_wanted: impl FnOnce(Option<&str>) -> bool,
    ) -> Result<bool, String> {
        self.write_attachments_checked(
            aster_id,
            None,
            AttachmentWrite::Replace(attachments),
            None,
            still_wanted,
        )
    }

    pub fn write_attachments_checked(
        &self,
        aster_id: &str,
        expected_state: Option<i64>,
        write: AttachmentWrite<'_>,
        body: Option<BodyRewrite<'_>>,
        still_wanted: impl FnOnce(Option<&str>) -> bool,
    ) -> Result<bool, String> {
        self.with_conn(|conn| {
            conn.execute_batch("BEGIN IMMEDIATE")?;
            let result = (|| {
                let current: Option<(Option<String>, Option<String>, i64)> = conn
                    .query_row(
                        "SELECT raw_headers, body_text, attachments_state FROM message_cache WHERE aster_id = ?1",
                        [aster_id],
                        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
                    )
                    .optional()?;
                let Some((current_raw, current_body, state)) = current else {
                    return Ok::<bool, rusqlite::Error>(false);
                };
                if expected_state.is_some_and(|expected| expected != state) {
                    return Ok(false);
                }
                if !still_wanted(current_raw.as_deref()) {
                    return Ok(false);
                }
                match write {
                    AttachmentWrite::Replace(attachments) => {
                        conn.execute(
                            "DELETE FROM message_attachment WHERE aster_id = ?1",
                            [aster_id],
                        )?;
                        for a in attachments {
                            conn.execute(
                                "INSERT INTO message_attachment (aster_id, seq, name, content_type, content_id, is_inline, size, data)
                                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                                rusqlite::params![
                                    aster_id,
                                    a.seq,
                                    a.name,
                                    a.content_type,
                                    a.content_id,
                                    a.is_inline as i32,
                                    a.size,
                                    a.data,
                                ],
                            )?;
                        }
                        conn.execute(
                            "UPDATE message_cache SET attachments_state = ?2, attachment_attempts = 0 WHERE aster_id = ?1",
                            rusqlite::params![aster_id, ATTACHMENTS_STORED],
                        )?;
                    }
                    AttachmentWrite::Fill { advertised, contents } => {
                        let mut stmt = conn.prepare(
                            "SELECT seq, name, content_type, content_id, is_inline, size
                             FROM message_attachment WHERE aster_id = ?1 ORDER BY seq ASC",
                        )?;
                        let rows = stmt
                            .query_map([aster_id], |row| {
                                Ok((
                                    row.get::<_, i64>(0)?,
                                    row.get::<_, String>(1)?,
                                    row.get::<_, String>(2)?,
                                    row.get::<_, Option<String>>(3)?,
                                    row.get::<_, i64>(4)? != 0,
                                    row.get::<_, i64>(5)?,
                                ))
                            })?
                            .collect::<rusqlite::Result<Vec<_>>>()?;
                        let unchanged = rows.len() == advertised.len()
                            && rows.iter().zip(advertised).all(|(row, a)| {
                                row.0 == a.seq
                                    && row.1 == a.name
                                    && row.2 == a.content_type
                                    && row.3 == a.content_id
                                    && row.4 == a.is_inline
                                    && row.5 == a.size
                            });
                        let complete = contents.len() == rows.len()
                            && contents.iter().zip(&rows).all(|((seq, data), row)| {
                                *seq == row.0 && data.len() as i64 == row.5
                            });
                        if !unchanged || !complete {
                            return Ok(false);
                        }
                        for (seq, data) in contents {
                            conn.execute(
                                "UPDATE message_attachment SET data = ?3 WHERE aster_id = ?1 AND seq = ?2",
                                rusqlite::params![aster_id, seq, data],
                            )?;
                        }
                        conn.execute(
                            "UPDATE message_cache SET attachments_state = ?2, attachment_attempts = 0 WHERE aster_id = ?1",
                            rusqlite::params![aster_id, ATTACHMENTS_STORED],
                        )?;
                    }
                    AttachmentWrite::Clear(new_state) => {
                        conn.execute(
                            "DELETE FROM message_attachment WHERE aster_id = ?1",
                            [aster_id],
                        )?;
                        conn.execute(
                            "UPDATE message_cache SET attachments_state = ?2 WHERE aster_id = ?1",
                            rusqlite::params![aster_id, new_state],
                        )?;
                    }
                }
                if let Some(rewrite) = body {
                    if current_raw.as_deref() == rewrite.seen_raw_headers
                        && current_body.as_deref() == rewrite.seen_body
                    {
                        write_body_in(conn, aster_id, rewrite.body, rewrite.raw_headers, true)?;
                    }
                }
                Ok(true)
            })();
            match result {
                Ok(written) => {
                    conn.execute_batch(if written { "COMMIT" } else { "ROLLBACK" })?;
                    Ok(written)
                }
                Err(e) => {
                    let _ = conn.execute_batch("ROLLBACK");
                    Err(e)
                }
            }
        })
    }

    pub fn store_on_demand_attachments(
        &self,
        aster_id: &str,
        parts: &[CachedAttachment],
    ) -> Result<(), String> {
        self.with_conn(|conn| {
            conn.execute_batch("BEGIN IMMEDIATE")?;
            let result = (|| {
                conn.execute(
                    "DELETE FROM message_attachment WHERE aster_id = ?1",
                    [aster_id],
                )?;
                for a in parts {
                    conn.execute(
                        "INSERT INTO message_attachment (aster_id, seq, name, content_type, content_id, is_inline, size, data)
                         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, X'')",
                        rusqlite::params![
                            aster_id,
                            a.seq,
                            a.name,
                            a.content_type,
                            a.content_id,
                            a.is_inline as i32,
                            a.size,
                        ],
                    )?;
                }
                conn.execute(
                    "UPDATE message_cache SET attachments_state = ?2, attachment_attempts = 0 WHERE aster_id = ?1",
                    rusqlite::params![aster_id, ATTACHMENTS_ON_DEMAND],
                )?;
                Ok::<(), rusqlite::Error>(())
            })();
            match result {
                Ok(()) => {
                    conn.execute_batch("COMMIT")?;
                    Ok(())
                }
                Err(e) => {
                    let _ = conn.execute_batch("ROLLBACK");
                    Err(e)
                }
            }
        })
    }

    pub fn drop_attachment_parts(&self, aster_id: &str, state: i64) -> Result<(), String> {
        self.with_conn(|conn| {
            conn.execute_batch("BEGIN IMMEDIATE")?;
            let result = (|| {
                conn.execute(
                    "DELETE FROM message_attachment WHERE aster_id = ?1",
                    [aster_id],
                )?;
                conn.execute(
                    "UPDATE message_cache SET attachments_state = ?2 WHERE aster_id = ?1",
                    rusqlite::params![aster_id, state],
                )?;
                Ok::<(), rusqlite::Error>(())
            })();
            match result {
                Ok(()) => {
                    conn.execute_batch("COMMIT")?;
                    Ok(())
                }
                Err(e) => {
                    let _ = conn.execute_batch("ROLLBACK");
                    Err(e)
                }
            }
        })
    }

    pub fn queued_note_rechecks(&self, limit: i64) -> Result<Vec<String>, String> {
        self.with_conn(|conn| {
            let mut stmt = conn.prepare("SELECT aster_id FROM attachment_note_recheck ORDER BY rowid LIMIT ?1")?;
            let rows = stmt.query_map([limit], |row| row.get::<_, String>(0))?;
            rows.collect()
        })
    }

    pub fn drop_note_recheck(&self, aster_id: &str) -> Result<(), String> {
        self.with_conn(|conn| {
            conn.execute("DELETE FROM attachment_note_recheck WHERE aster_id = ?1", [aster_id])?;
            Ok(())
        })
    }

    pub fn defer_note_recheck(&self, aster_id: &str) -> Result<(), String> {
        self.with_conn(|conn| {
            conn.execute("INSERT OR REPLACE INTO attachment_note_recheck (aster_id) VALUES (?1)", [aster_id])?;
            Ok(())
        })
    }

    pub fn set_attachments_state(&self, aster_id: &str, state: i64) -> Result<(), String> {
        self.with_conn(|conn| {
            conn.execute(
                "UPDATE message_cache SET attachments_state = ?2 WHERE aster_id = ?1",
                rusqlite::params![aster_id, state],
            )?;
            Ok(())
        })
    }

    pub fn attachments_state(&self, aster_id: &str) -> Result<i64, String> {
        self.with_conn(|conn| {
            conn.query_row(
                "SELECT attachments_state FROM message_cache WHERE aster_id = ?1",
                [aster_id],
                |r| r.get::<_, i64>(0),
            )
        })
    }

    pub fn bump_attachment_attempts(&self, aster_id: &str) -> Result<i64, String> {
        self.with_conn(|conn| {
            conn.execute(
                "UPDATE message_cache SET attachment_attempts = attachment_attempts + 1 WHERE aster_id = ?1",
                [aster_id],
            )?;
            conn.query_row(
                "SELECT attachment_attempts FROM message_cache WHERE aster_id = ?1",
                [aster_id],
                |r| r.get::<_, i64>(0),
            )
        })
    }

    pub fn get_message_attachments(&self, aster_id: &str) -> Result<Vec<CachedAttachment>, String> {
        self.with_conn(|conn| {
            let mut stmt = conn.prepare(
                "SELECT seq, name, content_type, content_id, is_inline, size, data
                 FROM message_attachment WHERE aster_id = ?1 ORDER BY seq ASC",
            )?;
            let rows = stmt.query_map([aster_id], |row| {
                Ok(CachedAttachment {
                    seq: row.get(0)?,
                    name: row.get(1)?,
                    content_type: row.get(2)?,
                    content_id: row.get(3)?,
                    is_inline: row.get::<_, i64>(4)? != 0,
                    size: row.get(5)?,
                    data: row.get(6)?,
                })
            })?;
            let mut out = Vec::new();
            for r in rows {
                out.push(r?);
            }
            Ok(out)
        })
    }

    pub fn get_message_attachment_meta(&self, aster_id: &str) -> Result<Vec<CachedAttachment>, String> {
        self.with_conn(|conn| {
            let mut stmt = conn.prepare(
                "SELECT seq, name, content_type, content_id, is_inline, size
                 FROM message_attachment WHERE aster_id = ?1 ORDER BY seq ASC",
            )?;
            let rows = stmt.query_map([aster_id], |row| {
                Ok(CachedAttachment {
                    seq: row.get(0)?,
                    name: row.get(1)?,
                    content_type: row.get(2)?,
                    content_id: row.get(3)?,
                    is_inline: row.get::<_, i64>(4)? != 0,
                    size: row.get(5)?,
                    data: Vec::new(),
                })
            })?;
            let mut out = Vec::new();
            for r in rows {
                out.push(r?);
            }
            Ok(out)
        })
    }

    pub fn get_message_attachment_layout(&self, aster_id: &str) -> Result<Vec<CachedAttachment>, String> {
        self.with_conn(|conn| {
            let mut stmt = conn.prepare(
                "SELECT seq, name, content_type, content_id, is_inline,
                        CASE WHEN length(data) > 0 THEN length(data) ELSE size END
                 FROM message_attachment WHERE aster_id = ?1 ORDER BY seq ASC",
            )?;
            let rows = stmt.query_map([aster_id], |row| {
                Ok(CachedAttachment {
                    seq: row.get(0)?,
                    name: row.get(1)?,
                    content_type: row.get(2)?,
                    content_id: row.get(3)?,
                    is_inline: row.get::<_, i64>(4)? != 0,
                    size: row.get(5)?,
                    data: Vec::new(),
                })
            })?;
            let mut out = Vec::new();
            for r in rows {
                out.push(r?);
            }
            Ok(out)
        })
    }

    pub fn get_attachment_meta_for_messages(
        &self,
        aster_ids: &[String],
    ) -> Result<HashMap<String, Vec<CachedAttachment>>, String> {
        self.with_conn(|conn| {
            let mut out: HashMap<String, Vec<CachedAttachment>> = HashMap::new();
            for chunk in unique_ids(aster_ids).chunks(SQL_IN_CHUNK) {
                let sql = format!(
                    "SELECT aster_id, seq, name, content_type, content_id, is_inline, size
                     FROM message_attachment WHERE aster_id IN ({}) ORDER BY aster_id, seq ASC",
                    sql_placeholders(chunk.len()),
                );
                let mut stmt = conn.prepare(&sql)?;
                let rows = stmt.query_map(rusqlite::params_from_iter(chunk), |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        CachedAttachment {
                            seq: row.get(1)?,
                            name: row.get(2)?,
                            content_type: row.get(3)?,
                            content_id: row.get(4)?,
                            is_inline: row.get::<_, i64>(5)? != 0,
                            size: row.get(6)?,
                            data: Vec::new(),
                        },
                    ))
                })?;
                for r in rows {
                    let (id, a) = r?;
                    out.entry(id).or_default().push(a);
                }
            }
            Ok(out)
        })
    }

    pub fn list_attachment_meta_for_folder(
        &self,
        folder: &str,
    ) -> Result<HashMap<String, Vec<CachedAttachment>>, String> {
        self.with_conn(|conn| {
            let mut stmt = conn.prepare(
                "SELECT a.aster_id, a.seq, a.name, a.content_type, a.content_id, a.is_inline, a.size
                 FROM message_attachment a
                 JOIN message_cache m ON m.aster_id = a.aster_id
                 WHERE m.folder = ?1 ORDER BY a.aster_id, a.seq ASC",
            )?;
            let rows = stmt.query_map([folder], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    CachedAttachment {
                        seq: row.get(1)?,
                        name: row.get(2)?,
                        content_type: row.get(3)?,
                        content_id: row.get(4)?,
                        is_inline: row.get::<_, i64>(5)? != 0,
                        size: row.get(6)?,
                        data: Vec::new(),
                    },
                ))
            })?;
            let mut out: HashMap<String, Vec<CachedAttachment>> = HashMap::new();
            for r in rows {
                let (id, att) = r?;
                out.entry(id).or_default().push(att);
            }
            Ok(out)
        })
    }

    pub fn list_attachment_backlog(&self, limit: i64) -> Result<Vec<(String, String)>, String> {
        self.with_conn(|conn| {
            let mut stmt = conn.prepare(
                "SELECT aster_id, folder FROM message_cache
                 WHERE attachments_state = ?1
                 ORDER BY attachment_attempts ASC, date DESC, created_at DESC LIMIT ?2",
            )?;
            let rows = stmt.query_map(rusqlite::params![ATTACHMENTS_PENDING, limit], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })?;
            let mut out = Vec::new();
            for r in rows {
                out.push(r?);
            }
            Ok(out)
        })
    }

    pub fn clear_pending(data_dir: &Path) -> bool {
        data_dir.join(PENDING_CLEAR_MARKER).exists()
    }

    pub fn end_pending_clear(data_dir: &Path) -> Result<(), String> {
        match std::fs::remove_file(data_dir.join(PENDING_CLEAR_MARKER)) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.to_string()),
            _ => Ok(()),
        }
    }

    pub async fn clear_user_data_or_defer(&self, data_dir: &Path) -> Result<(), String> {
        if let Err(e) = std::fs::write(data_dir.join(PENDING_CLEAR_MARKER), b"") {
            tracing::warn!("the note about clearing user data was not saved: {}", e);
        }
        let mut last_error = String::new();
        for attempt in 0..CLEAR_ATTEMPTS {
            if attempt > 0 {
                tokio::time::sleep(CLEAR_RETRY_DELAY).await;
            }
            match self.clear_all_user_data() {
                Ok(()) => return Self::end_pending_clear(data_dir),
                Err(e) => last_error = e,
            }
        }
        Err(last_error)
    }

    pub fn finish_pending_clear(&self, data_dir: &Path, device_linked: bool) -> Result<bool, String> {
        if !Self::clear_pending(data_dir) {
            return Ok(false);
        }
        if device_linked {
            if let Err(e) = Self::end_pending_clear(data_dir) {
                tracing::warn!("could not remove the note of an earlier sign-out: {}", e);
            }
            return Ok(false);
        }
        self.clear_all_user_data()?;
        Self::end_pending_clear(data_dir)?;
        Ok(true)
    }

    pub fn clear_all_user_data(&self) -> Result<(), String> {
        let result = self.with_conn(|conn| {
            let tx = conn.unchecked_transaction()?;
            for table in USER_DATA_TABLES {
                tx.execute_batch(&format!("DELETE FROM {};", table))?;
            }
            tx.execute_batch(history::HISTORY_CLEAR_SQL)?;
            tx.execute_batch("INSERT INTO message_fts(message_fts) VALUES('optimize');")?;
            tx.commit()?;
            self.clears.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(())
        });
        self.app_password_cache.clear();
        {
            let mut pins = self.append_pins.lock().unwrap_or_else(|e| e.into_inner());
            pins.clear();
            self.append_pin_sweep_len
                .store(APPEND_PIN_SWEEP_LEN, std::sync::atomic::Ordering::Relaxed);
        }
        self.flag_pins.lock().unwrap_or_else(|e| e.into_inner()).clear();
        *self.aster_sender_scope.lock().unwrap_or_else(|e| e.into_inner()) = None;
        result?;
        self.scrub_free_space()?;
        match self.path.parent() {
            Some(dir) => remove_old_copies(dir),
            None => Ok(()),
        }
    }

    fn scrub_free_space(&self) -> Result<(), String> {
        let busy = self.with_conn(|conn| {
            conn.pragma_update(None, "secure_delete", "ON")?;
            conn.execute_batch("VACUUM;")?;
            conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| r.get::<_, i64>(0))
        })?;
        if busy != 0 {
            return Err("the database is busy, so its log could not be emptied".to_string());
        }
        Ok(())
    }

}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CustomTag {
    pub tag_token: String,
    pub server_id: String,
    pub name: String,
    pub keyword: Option<String>,
    pub position: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CustomFolder {
    pub label_token: String,
    pub server_id: String,
    pub name: String,
    pub parent_token: Option<String>,
    pub sort_order: i64,
    pub created_at: Option<String>,
}

#[derive(Debug, Clone)]
pub struct JmapMailboxRow {
    pub id: String,
    pub name: String,
    pub parent_id: Option<String>,
    pub role: Option<String>,
    pub sort_order: i32,
    pub folder_label: String,
}

#[derive(Debug, Clone)]
pub struct JmapSubmissionRow {
    pub id: String,
    pub email_id: String,
    pub thread_id: String,
    pub identity_id: String,
    pub envelope: String,
    pub send_at: String,
    pub undo_status: String,
}

pub enum AttachmentWrite<'a> {
    Replace(&'a [CachedAttachment]),
    Fill {
        advertised: &'a [CachedAttachment],
        contents: &'a [(i64, Vec<u8>)],
    },
    Clear(i64),
}

pub struct BodyRewrite<'a> {
    pub seen_raw_headers: Option<&'a str>,
    pub seen_body: Option<&'a str>,
    pub body: &'a str,
    pub raw_headers: Option<&'a str>,
}

pub const ATTACHMENTS_NONE: i64 = 0;
pub const ATTACHMENTS_PENDING: i64 = 1;
pub const ATTACHMENTS_STORED: i64 = 2;
pub const ATTACHMENTS_FAILED: i64 = 3;
pub const ATTACHMENTS_ON_DEMAND: i64 = 4;

pub fn attachment_parts_known(state: i64) -> bool {
    state == ATTACHMENTS_STORED || state == ATTACHMENTS_ON_DEMAND
}

#[derive(Debug, Clone, PartialEq)]
pub struct CachedAttachment {
    pub seq: i64,
    pub name: String,
    pub content_type: String,
    pub content_id: Option<String>,
    pub is_inline: bool,
    pub size: i64,
    pub data: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct CachedSyncState {
    pub body_cached: bool,
    pub folder: String,
    pub flags: i64,
    pub raw_headers: Option<String>,
    pub uid_folders: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct CachedMessage {
    pub aster_id: String,
    pub folder: String,
    pub subject: Option<String>,
    pub sender: Option<String>,
    pub recipients: Option<String>,
    pub date: Option<String>,
    pub size: i64,
    pub flags: i64,
    pub body_text: Option<String>,
    pub raw_headers: Option<String>,
    pub imap_uid: u32,
    pub thread_id: Option<String>,
    pub attachments_state: i64,
}

#[cfg(test)]
mod encryption_tests {
    use super::*;

    fn seed_foreign_schema(dir: &Path, key: &[u8; 32], sql: &str) {
        let conn = Connection::open(dir.join("bridge.db")).unwrap();
        apply_key(&conn, key).unwrap();
        conn.execute_batch(sql).unwrap();
    }

    fn quarantined_files(dir: &Path) -> Vec<String> {
        std::fs::read_dir(dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().to_string())
            .filter(|n| n.starts_with("bridge.db.incompatible."))
            .collect()
    }

    #[test]
    fn outbox_without_status_is_repaired_in_place() {
        let dir = tempfile::tempdir().unwrap();
        let key = [5u8; 32];
        seed_foreign_schema(
            dir.path(),
            &key,
            "CREATE TABLE outbox (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                raw_mime BLOB NOT NULL,
                envelope_from TEXT NOT NULL,
                envelope_to TEXT NOT NULL,
                queued_at INTEGER NOT NULL
             );
             CREATE TABLE app_passwords (id TEXT PRIMARY KEY, label TEXT NOT NULL, hash TEXT NOT NULL, created_at TEXT NOT NULL DEFAULT (datetime('now')));
             INSERT INTO app_passwords (id, label, hash) VALUES ('p1', 'laptop', 'h');",
        );

        let db = Database::open_with_key(dir.path(), &key).unwrap();
        let id = db.outbox_insert(b"raw", "from@x", "to@y").unwrap();
        assert_eq!(db.outbox_get(id).unwrap().unwrap().status, "pending");
        assert_eq!(db.db_stats().unwrap().1, 1, "app passwords survive the repair");
        assert!(quarantined_files(dir.path()).is_empty());
    }

    #[test]
    fn an_outbox_from_before_apps_keeps_its_mail() {
        let dir = tempfile::tempdir().unwrap();
        let key = [5u8; 32];
        let older = OUTBOX_TABLE_SQL
            .replace(",\n    app_id TEXT", "")
            .replace(",\n    needs_automatic INTEGER NOT NULL DEFAULT 0", "")
            .replace(",\n    retried_at INTEGER", "");
        assert!(["app_id", "needs_automatic", "retried_at"].iter().all(|name| !older.contains(name)));
        seed_foreign_schema(
            dir.path(),
            &key,
            &format!("{older} INSERT INTO outbox (raw_mime, envelope_from, envelope_to, queued_at) VALUES (x'41', 'f', 't', 1);"),
        );

        let db = Database::open_with_key(dir.path(), &key).unwrap();
        let rows = db.outbox_list_pending().unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!((&rows[0].app_id, rows[0].needs_automatic), (&None, false));
        let id = db.outbox_insert_for(b"raw", "from@x", "to@y", Some("app"), true).unwrap();
        let row = db.outbox_get(id).unwrap().unwrap();
        assert_eq!((row.app_id.as_deref(), row.needs_automatic), (Some("app"), true));
        assert!(quarantined_files(dir.path()).is_empty());
    }

    #[test]
    fn unrecognized_outbox_is_moved_aside() {
        let dir = tempfile::tempdir().unwrap();
        let key = [6u8; 32];
        seed_foreign_schema(
            dir.path(),
            &key,
            "CREATE TABLE outbox (id INTEGER PRIMARY KEY, body TEXT, recipient TEXT);
             INSERT INTO outbox (body, recipient) VALUES ('hello', 'a@b');",
        );

        let db = Database::open_with_key(dir.path(), &key).unwrap();
        let id = db.outbox_insert(b"raw", "from@x", "to@y").unwrap();
        assert!(db.outbox_get(id).unwrap().is_some());
        let aside: i64 = db
            .with_conn(|conn| {
                conn.query_row(
                    "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name LIKE 'outbox_incompatible_%'",
                    [],
                    |r| r.get(0),
                )
            })
            .unwrap();
        assert_eq!(aside, 1);
    }

    #[test]
    fn incompatible_schema_is_quarantined_and_rebuilt() {
        let dir = tempfile::tempdir().unwrap();
        let key = [7u8; 32];
        seed_foreign_schema(
            dir.path(),
            &key,
            "CREATE TABLE message_cache (aster_id TEXT PRIMARY KEY, payload TEXT);",
        );

        let db = Database::open_with_key(dir.path(), &key).unwrap();
        assert_eq!(quarantined_files(dir.path()).len(), 1);
        db.upsert_cached_message("a1", "inbox", Some("s"), None, None, None, 1, None, None)
            .unwrap();
        assert!(db.get_cached_message("a1").unwrap().is_some());
        drop(db);

        let reopened = Database::open_with_key(dir.path(), &key).unwrap();
        assert!(reopened.get_cached_message("a1").unwrap().is_some());
        assert_eq!(quarantined_files(dir.path()).len(), 1, "a healthy database is not quarantined again");
    }

    #[test]
    fn transient_errors_are_not_treated_as_schema_errors() {
        for message in [
            "database is locked",
            "database table is locked",
            "message size repair failed: database is locked",
            "disk I/O error",
            "database or disk is full",
            "attempt to write a readonly database",
            "out of memory",
            "unable to open database file",
        ] {
            assert!(is_transient_db_error(message), "{}", message);
        }
        for message in [
            "table message_cache is missing columns: folder",
            "file is not a database",
            "database disk image is malformed",
            "FTS migration failed: no such column: payload",
            "no such table: outbox",
        ] {
            assert!(!is_transient_db_error(message), "{}", message);
        }
    }

    #[test]
    fn busy_database_is_reported_not_quarantined() {
        let dir = tempfile::tempdir().unwrap();
        let key = [8u8; 32];
        drop(Database::open_with_key(dir.path(), &key).unwrap());

        let holder = Connection::open(dir.path().join("bridge.db")).unwrap();
        apply_key(&holder, &key).unwrap();
        holder.pragma_update(None, "journal_mode", "DELETE").unwrap();
        holder.execute_batch("BEGIN EXCLUSIVE").unwrap();

        let result = Database::open_with_key(dir.path(), &key);
        assert!(result.is_err(), "a locked database must fail to open");
        assert!(quarantined_files(dir.path()).is_empty());
        assert!(dir.path().join("bridge.db").is_file());
        holder.execute_batch("ROLLBACK").unwrap();
        drop(holder);

        assert!(Database::open_with_key(dir.path(), &key).is_ok());
        assert!(quarantined_files(dir.path()).is_empty());
    }

    #[test]
    fn connection_pragmas_are_applied() {
        let dir = tempfile::tempdir().unwrap();
        let db = Database::open_with_key(dir.path(), &[4u8; 32]).unwrap();
        let conn = db.conn.lock().unwrap();
        let get = |name: &str| -> String {
            conn.query_row(&format!("PRAGMA {}", name), [], |r| {
                r.get::<_, rusqlite::types::Value>(0)
            })
            .map(|v| match v {
                rusqlite::types::Value::Integer(i) => i.to_string(),
                rusqlite::types::Value::Text(t) => t,
                other => format!("{:?}", other),
            })
            .unwrap()
        };
        assert_eq!(get("journal_mode"), "wal");
        assert_eq!(get("synchronous"), "1");
        assert_eq!(get("cache_size"), "-65536");
        assert_eq!(get("secure_delete"), "1");
        assert_eq!(get("foreign_keys"), "1");
        assert!(!get("cipher_version").is_empty());
    }

    #[test]
    fn fresh_db_is_encrypted() {
        let dir = tempfile::tempdir().unwrap();
        let key = [3u8; 32];
        let db = Database::open_with_key(dir.path(), &key).unwrap();
        drop(db);

        let bare = Connection::open(dir.path().join("bridge.db")).unwrap();
        assert!(!is_readable(&bare), "plaintext open of encrypted db must fail");
    }

    #[test]
    fn migrates_plaintext_db_preserving_data() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("bridge.db");

        {
            let plain = Connection::open(&db_path).unwrap();
            plain
                .execute_batch(
                    "CREATE TABLE app_passwords (
                        id TEXT PRIMARY KEY,
                        label TEXT NOT NULL,
                        hash TEXT NOT NULL,
                        created_at TEXT NOT NULL DEFAULT (datetime('now'))
                     );
                     INSERT INTO app_passwords (id, label, hash)
                     VALUES ('p1', 'thunderbird', 'argon2hash');",
                )
                .unwrap();
        }

        let key = [9u8; 32];
        let db = Database::open_with_key(dir.path(), &key).unwrap();
        let label: String = db
            .conn
            .lock()
            .unwrap()
            .query_row(
                "SELECT label FROM app_passwords WHERE id = 'p1'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(label, "thunderbird");
        drop(db);

        let bare = Connection::open(&db_path).unwrap();
        assert!(!is_readable(&bare), "migrated db must no longer be plaintext");

        let keyed = Connection::open(&db_path).unwrap();
        apply_key(&keyed, &key).unwrap();
        assert!(is_readable(&keyed), "migrated db must open with the key");
    }

    #[test]
    fn reopen_with_same_key_keeps_data_and_does_not_quarantine() {
        let dir = tempfile::tempdir().unwrap();
        let key = [5u8; 32];

        let db = Database::open_with_key(dir.path(), &key).unwrap();
        db.conn
            .lock()
            .unwrap()
            .execute(
                "INSERT INTO sync_state (key, value) VALUES ('marker', 'present')",
                [],
            )
            .unwrap();
        drop(db);

        let db2 = Database::open_with_key(dir.path(), &key).unwrap();
        let value: String = db2
            .conn
            .lock()
            .unwrap()
            .query_row(
                "SELECT value FROM sync_state WHERE key = 'marker'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(value, "present");
        assert!(
            !dir.path().join("bridge.db.unreadable").exists(),
            "a correct-key reopen must not quarantine the db"
        );
    }

    #[test]
    fn wrong_key_quarantines_and_recovers_fresh() {
        let dir = tempfile::tempdir().unwrap();

        let db = Database::open_with_key(dir.path(), &[1u8; 32]).unwrap();
        db.conn
            .lock()
            .unwrap()
            .execute(
                "INSERT INTO sync_state (key, value) VALUES ('marker', 'secret')",
                [],
            )
            .unwrap();
        drop(db);

        let db2 = Database::open_with_key(dir.path(), &[2u8; 32]).unwrap();
        let quarantined = std::fs::read_dir(dir.path())
            .unwrap()
            .filter_map(|e| e.ok())
            .any(|e| {
                e.file_name()
                    .to_string_lossy()
                    .starts_with("bridge.db.unreadable")
            });
        assert!(
            quarantined,
            "undecryptable db must be quarantined, not bricked"
        );
        let count: i64 = db2
            .conn
            .lock()
            .unwrap()
            .query_row(
                "SELECT count(*) FROM sync_state WHERE key = 'marker'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(count, 0, "fresh db must not expose old-key data");
    }

    #[test]
    fn repairs_a_legacy_outbox_table_without_a_status_column() {
        let dir = tempfile::tempdir().unwrap();
        let key = [11u8; 32];
        {
            let db = Database::open_with_key(dir.path(), &key).unwrap();
            db.conn
                .lock()
                .unwrap()
                .execute_batch(
                    "DROP INDEX IF EXISTS idx_outbox_status_queued;
                     DROP TABLE outbox;
                     CREATE TABLE outbox (
                         id INTEGER PRIMARY KEY AUTOINCREMENT,
                         raw_mime BLOB NOT NULL,
                         envelope_from TEXT NOT NULL,
                         envelope_to TEXT NOT NULL,
                         queued_at INTEGER NOT NULL
                     );",
                )
                .unwrap();
        }

        let db = Database::open_with_key(dir.path(), &key).unwrap();
        let conn = db.conn.lock().unwrap();
        let status_columns: i64 = conn
            .query_row(
                "SELECT count(*) FROM pragma_table_info('outbox') WHERE name = 'status'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(status_columns, 1, "outbox must regain its status column");
        let indexed: i64 = conn
            .query_row(
                "SELECT count(*) FROM sqlite_master WHERE type = 'index' AND name = 'idx_outbox_status_queued'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(indexed, 1, "the queued index must exist after repair");
    }

    #[test]
    fn recaches_only_messages_without_a_message_id() {
        let dir = tempfile::tempdir().unwrap();
        let db = Database::open_with_key(dir.path(), &[12u8; 32]).unwrap();
        let with_id = serde_json::json!({"is_html": false, "message_id": "<a@x.test>"}).to_string();
        let without_id = serde_json::json!({"is_html": false}).to_string();
        db.upsert_cached_message("keep", "inbox", Some("s"), Some("a@x.test"), Some("b@x.test"), Some("2026-09-01T00:00:00Z"), 1, Some("body"), Some(&with_id)).unwrap();
        db.upsert_cached_message("redo", "inbox", Some("s"), Some("a@x.test"), Some("b@x.test"), Some("2026-09-01T00:00:00Z"), 1, Some("body"), Some(&without_id)).unwrap();

        assert_eq!(db.recache_messages_without_message_id().unwrap(), 1);
        assert!(db.body_cached("keep"));
        assert!(!db.body_cached("redo"));
        assert_eq!(db.recache_messages_without_message_id().unwrap(), 0);
    }

    #[test]
    fn migrates_wal_mode_plaintext_db() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("bridge.db");

        {
            let plain = Connection::open(&db_path).unwrap();
            plain.pragma_update(None, "journal_mode", "WAL").unwrap();
            plain
                .execute_batch(
                    "CREATE TABLE sync_state (key TEXT PRIMARY KEY, value TEXT NOT NULL);
                     INSERT INTO sync_state (key, value) VALUES ('cursor', '42');",
                )
                .unwrap();
        }

        let key = [8u8; 32];
        let db = Database::open_with_key(dir.path(), &key).unwrap();
        let value: String = db
            .conn
            .lock()
            .unwrap()
            .query_row(
                "SELECT value FROM sync_state WHERE key = 'cursor'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(value, "42", "WAL-mode plaintext data must survive migration");
    }

    fn seed_plaintext(path: &Path) {
        let plain = Connection::open(path).unwrap();
        plain
            .execute_batch(
                "CREATE TABLE sync_state (key TEXT PRIMARY KEY, value TEXT NOT NULL);
                 INSERT INTO sync_state (key, value) VALUES ('cursor', '42'), ('folder', 'inbox');",
            )
            .unwrap();
    }

    fn plaintext_value(path: &Path, key: &str) -> Option<String> {
        let plain = Connection::open(path).unwrap();
        plain
            .query_row("SELECT value FROM sync_state WHERE key = ?1", [key], |r| r.get(0))
            .optional()
            .unwrap()
    }

    fn stored_value(db: &Database, key: &str) -> Option<String> {
        db.conn
            .lock()
            .unwrap()
            .query_row("SELECT value FROM sync_state WHERE key = ?1", [key], |r| r.get(0))
            .optional()
            .unwrap()
    }

    fn migration_leftovers(dir: &Path) -> Vec<String> {
        std::fs::read_dir(dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().to_string())
            .filter(|n| n.starts_with("bridge.db.plain") || n.starts_with("bridge.db.enc"))
            .collect()
    }

    fn encrypted_copy_beside(db_path: &Path, key: &[u8; 32]) -> PathBuf {
        let enc_path = sibling_path(db_path, ".copy");
        let plain = Connection::open(db_path).unwrap();
        export_encrypted(&plain, &enc_path, key).unwrap();
        enc_path
    }

    #[test]
    fn migration_keeps_every_row_and_leaves_no_plaintext_copy() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("bridge.db");
        seed_plaintext(&db_path);

        let key = [11u8; 32];
        let db = Database::open_with_key(dir.path(), &key).unwrap();
        assert_eq!(stored_value(&db, "cursor").as_deref(), Some("42"));
        assert_eq!(stored_value(&db, "folder").as_deref(), Some("inbox"));
        drop(db);

        assert!(migration_leftovers(dir.path()).is_empty());
        let bare = Connection::open(&db_path).unwrap();
        assert!(!is_readable(&bare));
    }

    #[test]
    fn failed_swap_leaves_the_plaintext_database_intact() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("bridge.db");
        seed_plaintext(&db_path);

        let key = [12u8; 32];
        let enc_path = db_path.with_extension("db.enc");
        let failing_rename = |from: &Path, to: &Path| {
            if from == enc_path.as_path() {
                Err(std::io::Error::other("injected rename failure"))
            } else {
                std::fs::rename(from, to)
            }
        };
        assert!(migrate_plaintext_with_rename(&db_path, &key, &failing_rename).is_err());

        assert_eq!(plaintext_value(&db_path, "cursor").as_deref(), Some("42"));
        assert_eq!(plaintext_value(&db_path, "folder").as_deref(), Some("inbox"));
        assert!(migration_leftovers(dir.path()).is_empty());

        let db = Database::open_with_key(dir.path(), &key).unwrap();
        assert_eq!(stored_value(&db, "cursor").as_deref(), Some("42"));
    }

    #[test]
    fn failed_export_leaves_the_plaintext_database_intact() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("bridge.db");
        seed_plaintext(&db_path);

        let blocker = db_path.with_extension("db.enc");
        std::fs::create_dir(&blocker).unwrap();
        std::fs::write(blocker.join("child"), b"x").unwrap();

        let key = [13u8; 32];
        assert!(migrate_plaintext_to_encrypted(&db_path, &key).is_err());
        assert_eq!(plaintext_value(&db_path, "cursor").as_deref(), Some("42"));
        assert!(!plaintext_backup_path(&db_path).exists());
    }

    #[test]
    fn interrupted_swap_is_restored_and_finished_on_next_open() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("bridge.db");
        seed_plaintext(&plaintext_backup_path(&db_path));

        let key = [14u8; 32];
        let db = Database::open_with_key(dir.path(), &key).unwrap();
        assert_eq!(stored_value(&db, "cursor").as_deref(), Some("42"));
        assert_eq!(stored_value(&db, "folder").as_deref(), Some("inbox"));
        drop(db);
        assert!(migration_leftovers(dir.path()).is_empty());
    }

    #[test]
    fn leftover_plaintext_copy_is_removed_once_its_rows_are_in_place() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("bridge.db");
        seed_plaintext(&db_path);

        let key = [15u8; 32];
        let enc_path = encrypted_copy_beside(&db_path, &key);
        std::fs::rename(&db_path, plaintext_backup_path(&db_path)).unwrap();
        std::fs::rename(&enc_path, &db_path).unwrap();

        let db = Database::open_with_key(dir.path(), &key).unwrap();
        assert_eq!(stored_value(&db, "cursor").as_deref(), Some("42"));
        drop(db);
        assert!(migration_leftovers(dir.path()).is_empty());
    }

    #[test]
    fn leftover_plaintext_copy_with_other_rows_is_kept() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("bridge.db");
        seed_plaintext(&db_path);

        let key = [16u8; 32];
        let enc_path = encrypted_copy_beside(&db_path, &key);
        Connection::open(&db_path)
            .unwrap()
            .execute_batch("INSERT INTO sync_state (key, value) VALUES ('extra', '1');")
            .unwrap();
        let backup = plaintext_backup_path(&db_path);
        std::fs::rename(&db_path, &backup).unwrap();
        std::fs::rename(&enc_path, &db_path).unwrap();

        let db = Database::open_with_key(dir.path(), &key).unwrap();
        assert_eq!(stored_value(&db, "cursor").as_deref(), Some("42"));
        drop(db);
        assert_eq!(plaintext_value(&backup, "extra").as_deref(), Some("1"));
    }

    #[test]
    fn a_plaintext_copy_left_by_a_failed_removal_is_removed_on_the_next_start() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("bridge.db");
        seed_plaintext(&db_path);

        let key = [17u8; 32];
        let failing_shred = |_: &Path| Err("injected removal failure".to_string());
        migrate_plaintext_with_hooks(
            &db_path,
            &key,
            &|from: &Path, to: &Path| std::fs::rename(from, to),
            &failing_shred,
        )
        .unwrap();
        let backup = plaintext_backup_path(&db_path);
        assert_eq!(plaintext_value(&backup, "cursor").as_deref(), Some("42"));
        assert!(copied_backup_marker_path(&db_path).is_file());

        let db = Database::open_with_key(dir.path(), &key).unwrap();
        assert_eq!(stored_value(&db, "cursor").as_deref(), Some("42"));
        assert!(!backup.exists());
        drop(db);
        assert!(migration_leftovers(dir.path()).is_empty());
    }

    #[test]
    fn older_plaintext_copies_are_removed_with_the_backup() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("bridge.db");
        seed_plaintext(&db_path);
        seed_plaintext(&plaintext_backup_path(&db_path));
        for suffix in ["", "-wal", "-shm"] {
            std::fs::write(dir.path().join(format!("bridge.db.plain.123{}", suffix)), b"old rows").unwrap();
        }
        let unrelated = dir.path().join("bridge.db.plain.notes");
        std::fs::write(&unrelated, b"keep").unwrap();

        let key = [19u8; 32];
        migrate_plaintext_with_hooks(
            &db_path,
            &key,
            &|from: &Path, to: &Path| std::fs::rename(from, to),
            &shred_db_files,
        )
        .unwrap();

        assert!(!copied_backup_marker_path(&db_path).exists());
        assert!(unrelated.is_file());
        std::fs::remove_file(&unrelated).unwrap();
        assert!(migration_leftovers(dir.path()).is_empty(), "{:?}", migration_leftovers(dir.path()));
    }

    #[test]
    fn an_older_plaintext_copy_that_cannot_be_removed_keeps_the_marker() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("bridge.db");
        std::fs::write(&db_path, b"").unwrap();
        let older = dir.path().join("bridge.db.plain.456");
        std::fs::write(&older, b"old rows").unwrap();
        mark_backup_copied(&db_path).unwrap();

        let shred_all_but_older = |p: &Path| {
            if p == older.as_path() {
                Err("injected removal failure".to_string())
            } else {
                shred_db_files(p)
            }
        };
        retire_copied_backup(&db_path, &shred_all_but_older);
        assert!(copied_backup_marker_path(&db_path).is_file());
        assert!(older.is_file());

        retire_copied_backup(&db_path, &shred_db_files);
        assert!(!copied_backup_marker_path(&db_path).exists());
        assert!(!older.exists());
    }

    #[test]
    fn a_plaintext_copy_is_removed_after_the_encrypted_database_changes() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("bridge.db");
        seed_plaintext(&db_path);

        let key = [18u8; 32];
        let failing_shred = |_: &Path| Err("injected removal failure".to_string());
        migrate_plaintext_with_hooks(
            &db_path,
            &key,
            &|from: &Path, to: &Path| std::fs::rename(from, to),
            &failing_shred,
        )
        .unwrap();
        let encrypted = Connection::open(&db_path).unwrap();
        apply_key(&encrypted, &key).unwrap();
        encrypted
            .execute_batch("INSERT INTO sync_state (key, value) VALUES ('later', '1');")
            .unwrap();
        drop(encrypted);
        best_effort_overwrite(&plaintext_backup_path(&db_path));
        std::fs::write(sibling_path(&plaintext_backup_path(&db_path), "-wal"), b"journal").unwrap();

        let db = Database::open_with_key(dir.path(), &key).unwrap();
        assert_eq!(stored_value(&db, "later").as_deref(), Some("1"));
        drop(db);
        assert!(migration_leftovers(dir.path()).is_empty());
    }

    #[test]
    fn a_failed_swap_leaves_no_copied_marker() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("bridge.db");
        seed_plaintext(&db_path);

        let key = [19u8; 32];
        let enc_path = db_path.with_extension("db.enc");
        let failing_rename = |from: &Path, to: &Path| {
            if from == enc_path.as_path() {
                Err(std::io::Error::other("injected rename failure"))
            } else {
                std::fs::rename(from, to)
            }
        };
        std::fs::write(copied_backup_marker_path(&db_path), b"1").unwrap();
        assert!(migrate_plaintext_with_rename(&db_path, &key, &failing_rename).is_err());
        assert!(!copied_backup_marker_path(&db_path).exists());
        assert_eq!(plaintext_value(&db_path, "cursor").as_deref(), Some("42"));
    }

    #[test]
    fn a_stray_plaintext_journal_without_its_database_is_removed() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("bridge.db");
        let key = [20u8; 32];
        drop(Database::open_with_key(dir.path(), &key).unwrap());
        std::fs::write(sibling_path(&plaintext_backup_path(&db_path), "-wal"), b"journal").unwrap();

        drop(Database::open_with_key(dir.path(), &key).unwrap());
        assert!(migration_leftovers(dir.path()).is_empty());
    }

    #[test]
    fn an_unreadable_database_keeps_the_plaintext_copy_even_when_marked() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("bridge.db");
        seed_plaintext(&db_path);

        let key = [21u8; 32];
        let failing_shred = |_: &Path| Err("injected removal failure".to_string());
        migrate_plaintext_with_hooks(
            &db_path,
            &key,
            &|from: &Path, to: &Path| std::fs::rename(from, to),
            &failing_shred,
        )
        .unwrap();

        drop(Database::open_with_key(dir.path(), &[22u8; 32]).unwrap());
        let backup = plaintext_backup_path(&db_path);
        assert_eq!(plaintext_value(&backup, "cursor").as_deref(), Some("42"));
        assert!(!copied_backup_marker_path(&db_path).exists());
    }

    #[test]
    fn body_cached_reflects_cached_state() {
        let dir = tempfile::tempdir().unwrap();
        let db = Database::open_with_key(dir.path(), &[4u8; 32]).unwrap();

        assert!(!db.body_cached("unknown-id"), "unknown id is not cached");

        db.upsert_cached_message("m-nobody", "inbox", Some("s"), None, None, None, 0, None, None)
            .unwrap();
        assert!(
            !db.body_cached("m-nobody"),
            "row without a body must not count as cached"
        );

        db.upsert_cached_message(
            "m-withbody",
            "inbox",
            Some("s"),
            None,
            None,
            None,
            4,
            Some("body"),
            None,
        )
        .unwrap();
        assert!(
            db.body_cached("m-withbody"),
            "row with a body must count as cached (skips re-decrypt)"
        );
    }
}

#[cfg(test)]
mod db_tests {
    use super::*;
    use rusqlite::OptionalExtension;

    fn open_db() -> (tempfile::TempDir, Database) {
        let dir = tempfile::tempdir().unwrap();
        let db = Database::open_with_key(dir.path(), &[7u8; 32]).unwrap();
        (dir, db)
    }

    fn insert(db: &Database, aster_id: &str, folder: &str) {
        db.upsert_cached_message(aster_id, folder, Some("subj"), Some("from@x"), Some("to@x"), Some("2026-01-01"), 10, Some("body"), Some("headers"))
            .unwrap();
    }

    const ME: &str = "alice@example.test";
    const THEM: &str = "bob@example.test";
    const TOPIC: &str = "Project question";

    #[allow(clippy::too_many_arguments)]
    fn thread_msg(db: &Database, id: &str, folder: &str, subject: &str, from: &str, to: &str, date: &str, meta: serde_json::Value) {
        db.upsert_cached_message(id, folder, Some(subject), Some(from), Some(to), Some(date), 10, Some("body"), Some(&meta.to_string()))
            .unwrap();
    }

    fn sent(db: &Database, id: &str, date: &str, meta: serde_json::Value) {
        thread_msg(db, id, "sent", TOPIC, ME, THEM, date, meta);
    }

    fn received(db: &Database, id: &str, date: &str, meta: serde_json::Value) {
        thread_msg(db, id, "inbox", &format!("Re: {}", TOPIC), &format!("Bob <{}>", THEM), ME, date, meta);
    }

    fn thread_id_of(db: &Database, id: &str) -> String {
        let msg = db.get_cached_message(id).unwrap().unwrap();
        msg.thread_id.unwrap_or(msg.aster_id)
    }

    fn learned_keys(db: &Database) -> Vec<(String, String)> {
        db.with_conn(|conn| {
            let mut stmt = conn.prepare("SELECT msg_key, aster_id FROM message_thread_key WHERE learned = 1 ORDER BY msg_key")?;
            let rows = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?;
            rows.collect::<Result<Vec<_>, _>>()
        })
        .unwrap()
    }

    fn note_echo(db: &Database, id: &str, message_id: &str, to: &str, date: &str) {
        let _ = db.note_server_echo(id, message_id, Some(TOPIC), Some(to), Some(date)).unwrap();
    }

    fn message_id_of(db: &Database, id: &str) -> (Option<String>, Option<String>) {
        let msg = db.get_cached_message(id).unwrap().unwrap();
        let in_headers = msg
            .raw_headers
            .and_then(|raw| serde_json::from_str::<serde_json::Value>(&raw).ok())
            .and_then(|meta| meta.get("message_id").and_then(|v| v.as_str()).map(str::to_string));
        let column: Option<String> = db
            .with_conn(|conn| {
                conn.query_row("SELECT message_id FROM message_cache WHERE aster_id = ?1", [id], |r| r.get(0))
            })
            .unwrap();
        (column, in_headers)
    }

    #[test]
    fn the_servers_copy_of_a_sent_mail_gives_the_sent_copy_its_message_id() {
        let (_d, db) = open_db();
        sent(&db, "sent-1", "2026-03-02T09:00:00Z", serde_json::json!({"message_id": null}));
        note_echo(&db, "echo-1", "<sent-1-id@example.test>", THEM, "2026-03-02T09:00:03Z");

        assert!(db.is_server_echo("echo-1"));
        let (column, header) = message_id_of(&db, "sent-1");
        assert_eq!(column.as_deref(), Some("sent-1-id@example.test"));
        assert_eq!(header.as_deref(), Some("<sent-1-id@example.test>"));

        received(
            &db,
            "reply-1",
            "2026-03-02T09:30:00Z",
            serde_json::json!({"message_id": "<reply-1@mail.test>", "in_reply_to": "<sent-1-id@example.test>"}),
        );
        assert_eq!(thread_id_of(&db, "reply-1"), thread_id_of(&db, "sent-1"));
    }

    #[test]
    fn deleting_the_sent_copy_releases_only_its_own_echo() {
        for by_uid in [false, true] {
            let (_d, db) = open_db();
            for (n, date) in [(1, "2026-03-02T09:00:00Z"), (2, "2026-03-03T09:00:00Z")] {
                sent(&db, &format!("sent-{n}"), date, serde_json::json!({"message_id": null}));
                note_echo(&db, &format!("echo-{n}"), &format!("<id-{n}@example.test>"), THEM, date);
                assert!(db.is_server_echo(&format!("echo-{n}")));
            }
            if by_uid {
                let uid = db.assign_uid_if_missing("sent", "sent-1").unwrap();
                db.delete_message_by_uid(uid as i64, "sent").unwrap();
            } else {
                db.delete_message_by_aster_id("sent-1").unwrap();
            }
            assert!(!db.is_server_echo("echo-1"), "by uid: {by_uid}");
            assert!(db.is_server_echo("echo-2"), "by uid: {by_uid}");
        }
    }

    #[test]
    fn trimming_the_cache_keeps_the_echo_of_a_trimmed_sent_copy_hidden() {
        let (_d, db) = open_db();
        sent(&db, "sent-1", "2026-03-02T09:00:00Z", serde_json::json!({"message_id": null}));
        note_echo(&db, "echo-1", "<sent-1-id@example.test>", THEM, "2026-03-02T09:00:03Z");
        assert_eq!(db.trim_folders_to_newest(0).unwrap(), vec!["sent-1".to_string()]);
        assert!(db.is_server_echo("echo-1"));
    }

    #[test]
    fn an_echo_seen_before_its_sent_copy_is_matched_when_the_sent_copy_arrives() {
        let (_d, db) = open_db();
        note_echo(&db, "echo-1", "<sent-1-id@example.test>", THEM, "2026-03-02T09:00:03Z");
        sent(&db, "sent-1", "2026-03-02T09:00:00Z", serde_json::json!({"message_id": null}));
        assert_eq!(message_id_of(&db, "sent-1").0, None);
        assert!(!db.is_server_echo("echo-1"));

        assert!(db.adopt_server_echo_for("sent-1").unwrap());
        assert!(db.is_server_echo("echo-1"));
        assert_eq!(message_id_of(&db, "sent-1").0.as_deref(), Some("sent-1-id@example.test"));
        assert!(!db.adopt_server_echo_for("sent-1").unwrap(), "a sent copy takes one echo only");
    }

    #[test]
    fn a_sent_copy_that_already_has_a_message_id_keeps_it_and_also_answers_to_the_echoes() {
        let (_d, db) = open_db();
        sent(&db, "sent-1", "2026-03-02T09:00:00Z", serde_json::json!({"message_id": "<client-chosen@example.test>"}));
        db.update_message_thread_and_msgid("sent-1", None, Some("client-chosen@example.test")).unwrap();
        note_echo(&db, "echo-1", "<server-chosen@example.test>", THEM, "2026-03-02T09:00:03Z");

        let (column, header) = message_id_of(&db, "sent-1");
        assert_eq!(column.as_deref(), Some("client-chosen@example.test"));
        assert_eq!(header.as_deref(), Some("<client-chosen@example.test>"));
        received(
            &db,
            "reply-1",
            "2026-03-02T09:30:00Z",
            serde_json::json!({"message_id": "<reply-1@mail.test>", "in_reply_to": "<server-chosen@example.test>"}),
        );
        assert_eq!(thread_id_of(&db, "reply-1"), thread_id_of(&db, "sent-1"));
    }

    #[test]
    fn an_echo_belongs_only_to_the_sent_mail_it_describes() {
        let cases = [
            ("another recipient", TOPIC, "carol@example.test", "2026-03-02T09:00:03Z"),
            ("another subject", "Something else", THEM, "2026-03-02T09:00:03Z"),
            ("a reply under the subject", "Re: Project question", THEM, "2026-03-02T09:00:03Z"),
            ("sent long before", TOPIC, THEM, "2026-03-02T09:10:00Z"),
        ];
        for (label, subject, to, at) in cases {
            let (_d, db) = open_db();
            sent(&db, "sent-1", "2026-03-02T09:00:00Z", serde_json::json!({"message_id": null}));
            assert!(!db.note_server_echo("echo-1", "<other@example.test>", Some(subject), Some(to), Some(at)).unwrap());
            assert!(!db.is_server_echo("echo-1"), "{}", label);
            assert_eq!(message_id_of(&db, "sent-1").0, None, "{}", label);
        }
    }

    #[test]
    fn two_echoes_do_not_claim_the_same_sent_copy() {
        let (_d, db) = open_db();
        sent(&db, "sent-1", "2026-03-02T09:00:00Z", serde_json::json!({"message_id": null}));
        sent(&db, "sent-2", "2026-03-02T09:00:50Z", serde_json::json!({"message_id": null}));
        note_echo(&db, "echo-1", "<first@example.test>", THEM, "2026-03-02T09:00:02Z");
        note_echo(&db, "echo-2", "<second@example.test>", THEM, "2026-03-02T09:00:52Z");

        assert_eq!(message_id_of(&db, "sent-1").0.as_deref(), Some("first@example.test"));
        assert_eq!(message_id_of(&db, "sent-2").0.as_deref(), Some("second@example.test"));
    }

    #[test]
    fn a_listed_echo_leaves_the_inbox_and_its_replies_join_the_sent_copy() {
        let (_d, db) = open_db();
        thread_msg(&db, "echo-1", "inbox", TOPIC, ME, THEM, "2026-03-02T09:00:03Z", serde_json::json!({"message_id": "<sent-1-id@example.test>"}));
        note_echo(&db, "echo-1", "<sent-1-id@example.test>", THEM, "2026-03-02T09:00:03Z");
        received(
            &db,
            "reply-1",
            "2026-03-02T09:30:00Z",
            serde_json::json!({"message_id": "<reply-1@mail.test>", "in_reply_to": "<sent-1-id@example.test>"}),
        );
        sent(&db, "sent-1", "2026-03-02T09:00:00Z", serde_json::json!({"message_id": null}));

        assert!(db.adopt_server_echo_for("sent-1").unwrap());
        assert!(db.get_cached_message("echo-1").unwrap().is_none());
        assert_eq!(thread_id_of(&db, "reply-1"), thread_id_of(&db, "sent-1"));
        let (entries, _, _, _) = db.jmap_changes_since("Email", 0).unwrap();
        assert!(entries.iter().any(|entry| entry.0 == "echo-1" && entry.1 == "destroyed"));
    }

    #[test]
    fn an_echo_filed_in_another_folder_stays_there() {
        let (_d, db) = open_db();
        note_echo(&db, "echo-1", "<sent-1-id@example.test>", THEM, "2026-03-02T09:00:03Z");
        thread_msg(&db, "echo-1", "archive", TOPIC, ME, THEM, "2026-03-02T09:00:03Z", serde_json::json!({}));
        sent(&db, "sent-1", "2026-03-02T09:00:00Z", serde_json::json!({"message_id": null}));

        assert!(!db.adopt_server_echo_for("sent-1").unwrap());
        assert!(!db.is_server_echo("echo-1"));
        assert!(db.get_cached_message("echo-1").unwrap().is_some());
    }

    #[test]
    fn clearing_the_account_forgets_the_echoes() {
        let (_d, db) = open_db();
        sent(&db, "sent-1", "2026-03-02T09:00:00Z", serde_json::json!({"message_id": null}));
        note_echo(&db, "echo-1", "<sent-1-id@example.test>", THEM, "2026-03-02T09:00:03Z");
        assert!(db.is_server_echo("echo-1"));
        db.clear_user_data().unwrap();
        assert!(!db.is_server_echo("echo-1"));
    }

    #[test]
    fn a_conversation_whose_sent_copies_lack_the_ids_they_went_out_under_stays_one_thread() {
        let (_d, db) = open_db();
        sent(&db, "sent-1", "2026-03-02T09:00:00Z", serde_json::json!({}));
        received(
            &db,
            "reply-1",
            "2026-03-02T09:30:00Z",
            serde_json::json!({"message_id": "<reply-1@mail.test>", "in_reply_to": "<sent-1-id@example.test>", "references": "<sent-1-id@example.test>"}),
        );
        let both = "<sent-1-id@example.test> <reply-1@mail.test>";
        sent(&db, "sent-2", "2026-03-02T10:00:00Z", serde_json::json!({"in_reply_to": both, "references": both}));
        received(
            &db,
            "reply-2",
            "2026-03-02T10:30:00Z",
            serde_json::json!({
                "message_id": "<reply-2@mail.test>",
                "in_reply_to": "<sent-2-id@example.test>",
                "references": "<sent-1-id@example.test> <reply-1@mail.test> <sent-2-id@example.test>",
            }),
        );
        let all = "<sent-1-id@example.test> <reply-1@mail.test> <sent-2-id@example.test> <reply-2@mail.test>";
        sent(&db, "sent-3", "2026-03-02T18:00:00Z", serde_json::json!({"in_reply_to": all, "references": all}));

        let root = thread_id_of(&db, "sent-1");
        for id in ["reply-1", "sent-2", "reply-2", "sent-3"] {
            assert_eq!(thread_id_of(&db, id), root, "{} should be in the first message's thread", id);
        }
        assert_eq!(
            learned_keys(&db),
            vec![
                ("sent-1-id@example.test".to_string(), "sent-1".to_string()),
                ("sent-2-id@example.test".to_string(), "sent-2".to_string()),
            ]
        );
    }

    #[test]
    fn repairing_threads_links_a_reply_that_was_cached_before_its_sent_copy() {
        let (_d, db) = open_db();
        received(&db, "reply-1", "2026-03-02T09:30:00Z", serde_json::json!({"message_id": "<r1@host.test>", "in_reply_to": "<gone@me.test>"}));
        sent(&db, "sent-1", "2026-03-02T09:00:00Z", serde_json::json!({}));
        received(&db, "reply-2", "2026-03-02T10:30:00Z", serde_json::json!({"message_id": "<r2@host.test>", "in_reply_to": "<r1@host.test>", "references": "<gone@me.test> <r1@host.test>"}));
        assert_ne!(thread_id_of(&db, "reply-1"), thread_id_of(&db, "sent-1"), "the arrival order left them apart");

        let before = db.jmap_state_get("Email").unwrap();
        assert!(db.repair_threads().unwrap() > 0);

        let root = thread_id_of(&db, "sent-1");
        assert_eq!(thread_id_of(&db, "reply-1"), root);
        assert_eq!(thread_id_of(&db, "reply-2"), root);
        assert!(db.jmap_state_get("Email").unwrap() > before, "clients are told the messages moved");
        assert_eq!(learned_keys(&db), vec![("gone@me.test".to_string(), "sent-1".to_string())]);

        let state = db.jmap_state_get("Email").unwrap();
        assert_eq!(db.repair_threads().unwrap(), 0, "a second run has nothing left to move");
        assert_eq!(db.jmap_state_get("Email").unwrap(), state);
        assert_eq!(thread_id_of(&db, "reply-1"), root);
    }

    fn bob() -> String {
        format!("Bob <{}>", THEM)
    }

    fn answer() -> String {
        format!("Re: {}", TOPIC)
    }

    #[test]
    fn a_sent_reply_without_reply_headers_joins_the_conversation_it_answers() {
        let (_d, db) = open_db();
        thread_msg(&db, "q1", "inbox", TOPIC, &bob(), ME, "2026-03-02T09:00:00Z", serde_json::json!({"message_id": "<q1@host.test>"}));
        thread_msg(&db, "mine-1", "sent", &answer(), ME, THEM, "2026-03-02T09:30:00Z", serde_json::json!({}));
        thread_msg(
            &db,
            "a2",
            "inbox",
            &answer(),
            &bob(),
            ME,
            "2026-03-02T10:00:00Z",
            serde_json::json!({"message_id": "<a2@host.test>", "in_reply_to": "<server-1@me.test>", "references": "<q1@host.test> <server-1@me.test>"}),
        );
        thread_msg(&db, "mine-2", "sent", &answer(), ME, THEM, "2026-03-03T02:30:00Z", serde_json::json!({}));

        let root = thread_id_of(&db, "q1");
        for id in ["mine-1", "a2", "mine-2"] {
            assert_eq!(thread_id_of(&db, id), root, "{} should be in the conversation it belongs to", id);
        }
    }

    #[test]
    fn repairing_threads_joins_a_sent_reply_that_was_cached_before_the_mail_it_answers() {
        let (_d, db) = open_db();
        thread_msg(&db, "mine-1", "sent", &answer(), ME, THEM, "2026-03-02T09:30:00Z", serde_json::json!({}));
        thread_msg(&db, "q1", "inbox", TOPIC, &bob(), ME, "2026-03-02T09:00:00Z", serde_json::json!({"message_id": "<q1@host.test>"}));
        assert_ne!(thread_id_of(&db, "mine-1"), thread_id_of(&db, "q1"));

        assert!(db.repair_threads().unwrap() > 0);
        assert_eq!(thread_id_of(&db, "mine-1"), thread_id_of(&db, "q1"));
        assert_eq!(db.repair_threads().unwrap(), 0);
    }

    #[test]
    fn a_sent_message_that_is_not_clearly_an_answer_stays_in_its_own_conversation() {
        let cases: [(&str, &str, &str); 5] = [
            ("Re: Project question", "carol@example.test", "2026-03-02T09:30:00Z"),
            ("Project question", THEM, "2026-03-02T09:30:00Z"),
            ("Fwd: Project question", THEM, "2026-03-02T09:30:00Z"),
            ("Re: Project question", THEM, "2026-04-20T09:30:00Z"),
            ("Re: Project question", THEM, "2026-03-02T08:30:00Z"),
        ];
        for (subject, to, date) in cases {
            let (_d, db) = open_db();
            thread_msg(&db, "q1", "inbox", TOPIC, &bob(), ME, "2026-03-02T09:00:00Z", serde_json::json!({"message_id": "<q1@host.test>"}));
            thread_msg(&db, "mine", "sent", subject, ME, to, date, serde_json::json!({}));
            assert_ne!(thread_id_of(&db, "mine"), thread_id_of(&db, "q1"), "{} to {} on {}", subject, to, date);
            let _ = db.repair_threads().unwrap();
            assert_ne!(thread_id_of(&db, "mine"), thread_id_of(&db, "q1"), "after repair: {} to {} on {}", subject, to, date);
        }
    }

    #[test]
    fn repairing_threads_keeps_replies_to_the_servers_id_in_the_conversation() {
        let (_d, db) = open_db();
        sent(&db, "sent-1", "2026-03-02T09:00:00Z", serde_json::json!({"message_id": "<own@me.test>"}));
        note_echo(&db, "echo-1", "<server-1@me.test>", THEM, "2026-03-02T09:00:03Z");
        received(&db, "reply-1", "2026-09-02T09:30:00Z", serde_json::json!({"message_id": "<r1@host.test>", "in_reply_to": "<server-1@me.test>"}));
        assert_eq!(thread_id_of(&db, "reply-1"), thread_id_of(&db, "sent-1"));

        assert_eq!(db.repair_threads().unwrap(), 0);
        assert_eq!(thread_id_of(&db, "reply-1"), thread_id_of(&db, "sent-1"));
    }

    #[test]
    fn repairing_threads_keeps_unrelated_mail_apart() {
        let (_d, db) = open_db();
        sent(&db, "sent-1", "2026-03-02T09:00:00Z", serde_json::json!({}));
        thread_msg(&db, "other", "inbox", "Lunch", "carol@example.test", ME, "2026-03-02T09:10:00Z", serde_json::json!({"message_id": "<o@host.test>"}));
        let (a, b) = (thread_id_of(&db, "sent-1"), thread_id_of(&db, "other"));
        assert_eq!(db.repair_threads().unwrap(), 0);
        assert_eq!(thread_id_of(&db, "sent-1"), a);
        assert_eq!(thread_id_of(&db, "other"), b);
    }

    #[test]
    fn a_learned_id_matches_replies_that_arrive_later_without_guessing_again() {
        let (_d, db) = open_db();
        sent(&db, "sent-1", "2026-03-02T09:00:00Z", serde_json::json!({}));
        received(&db, "reply-1", "2026-03-02T09:30:00Z", serde_json::json!({"message_id": "<r1@host.test>", "in_reply_to": "<gone@me.test>"}));
        thread_msg(&db, "sent-other", "sent", TOPIC, ME, "other@example.test", "2026-03-03T09:00:00Z", serde_json::json!({}));
        received(&db, "reply-again", "2026-03-03T10:00:00Z", serde_json::json!({"message_id": "<r2@host.test>", "in_reply_to": "<gone@me.test>"}));
        assert_eq!(thread_id_of(&db, "reply-1"), thread_id_of(&db, "sent-1"));
        assert_eq!(thread_id_of(&db, "reply-again"), thread_id_of(&db, "sent-1"));
        assert_eq!(learned_keys(&db), vec![("gone@me.test".to_string(), "sent-1".to_string())]);
    }

    #[test]
    fn a_reply_to_the_older_of_two_sent_messages_is_not_given_to_the_newer_one() {
        let (_d, db) = open_db();
        sent(&db, "sent-a", "2026-03-02T10:00:00Z", serde_json::json!({}));
        sent(&db, "sent-b", "2026-03-02T11:00:00Z", serde_json::json!({}));
        received(&db, "reply-b", "2026-03-02T12:00:00Z", serde_json::json!({"message_id": "<rb@host.test>", "in_reply_to": "<id-b@me.test>"}));
        received(&db, "reply-a", "2026-03-02T13:00:00Z", serde_json::json!({"message_id": "<ra@host.test>", "in_reply_to": "<id-a@me.test>"}));
        assert_eq!(thread_id_of(&db, "reply-b"), thread_id_of(&db, "sent-b"));
        assert_eq!(thread_id_of(&db, "reply-a"), thread_id_of(&db, "sent-a"));
        assert_ne!(thread_id_of(&db, "sent-a"), thread_id_of(&db, "sent-b"));
    }

    #[test]
    fn a_reply_is_not_attached_to_a_sent_message_that_does_not_fit() {
        let cases = [
            ("undated", TOPIC, ME, THEM, ""),
            ("unknown date", TOPIC, ME, THEM, "not-a-date"),
            ("another subject", "Something else", ME, THEM, "2026-03-02T09:00:00Z"),
            ("another correspondent", TOPIC, ME, "someone@else.test", "2026-03-02T09:00:00Z"),
            ("sent after the reply", TOPIC, ME, THEM, "2026-03-02T13:00:00Z"),
            ("sent over a month before", TOPIC, ME, THEM, "2026-01-05T09:00:00Z"),
            ("not a sent message", TOPIC, ME, THEM, "2026-03-02T09:00:00Z"),
        ];
        for (name, subject, from, to, date) in cases {
            let (_d, db) = open_db();
            let folder = if name == "not a sent message" { "archive" } else { "sent" };
            thread_msg(&db, "candidate", folder, subject, from, to, date, serde_json::json!({}));
            received(&db, "reply", "2026-03-02T12:00:00Z", serde_json::json!({"message_id": "<r@host.test>", "in_reply_to": "<gone@me.test>"}));
            assert_ne!(thread_id_of(&db, "reply"), thread_id_of(&db, "candidate"), "{}", name);
            assert!(learned_keys(&db).is_empty(), "{}", name);
        }
    }

    #[test]
    fn updating_the_thread_index_preserves_existing_keys() {
        let (_dir, db) = open_db();
        let conn = db.conn.lock().unwrap();
        conn.execute_batch(
            "ALTER TABLE message_thread_key DROP COLUMN learned;
             INSERT INTO message_thread_key (msg_key, aster_id) VALUES ('old@example.test', 'old');",
        ).unwrap();
        Database::prepare_schema(&conn).unwrap();
        let learned: i64 = conn.query_row(
            "SELECT learned FROM message_thread_key WHERE msg_key = 'old@example.test' AND aster_id = 'old'",
            [],
            |row| row.get(0),
        ).unwrap();
        assert_eq!(learned, 0);
    }

    #[test]
    fn a_reply_without_a_date_does_not_guess_a_sent_parent() {
        let (_d, db) = open_db();
        sent(&db, "sent-1", "2026-03-02T09:00:00Z", serde_json::json!({}));
        received(&db, "reply", "", serde_json::json!({"in_reply_to": "<unknown@me.test>"}));
        assert!(learned_keys(&db).is_empty());
        assert_ne!(thread_id_of(&db, "reply"), thread_id_of(&db, "sent-1"));
    }

    #[test]
    fn a_reply_to_an_id_that_is_known_learns_nothing() {
        let (_d, db) = open_db();
        sent(&db, "sent-1", "2026-03-02T09:00:00Z", serde_json::json!({"message_id": "<known@me.test>"}));
        received(&db, "reply", "2026-03-02T12:00:00Z", serde_json::json!({"message_id": "<r@host.test>", "in_reply_to": "<known@me.test>"}));
        assert_eq!(thread_id_of(&db, "reply"), thread_id_of(&db, "sent-1"));
        assert!(learned_keys(&db).is_empty());
    }

    #[test]
    fn a_sent_message_never_learns_an_id_from_its_own_reply_headers() {
        let (_d, db) = open_db();
        sent(&db, "sent-1", "2026-03-02T09:00:00Z", serde_json::json!({}));
        sent(&db, "sent-2", "2026-03-02T10:00:00Z", serde_json::json!({"in_reply_to": "<gone@me.test>"}));
        assert!(learned_keys(&db).is_empty());
        assert_ne!(thread_id_of(&db, "sent-2"), thread_id_of(&db, "sent-1"));
    }

    #[test]
    fn a_learned_id_goes_with_the_message_it_was_learned_for() {
        let (_d, db) = open_db();
        sent(&db, "sent-1", "2026-03-02T09:00:00Z", serde_json::json!({}));
        received(&db, "reply", "2026-03-02T12:00:00Z", serde_json::json!({"message_id": "<r@host.test>", "in_reply_to": "<gone@me.test>"}));
        assert_eq!(learned_keys(&db).len(), 1);
        db.delete_message_by_aster_id("sent-1").unwrap();
        assert!(learned_keys(&db).is_empty());
    }

    #[test]
    fn pending_flag_push_keeps_the_latest_value_per_bit() {
        let (_d, db) = open_db();
        db.record_pending_flag_pushes(&[("m1".to_string(), true), ("m2".to_string(), true)], 1)
            .unwrap();
        db.record_pending_flag_pushes(&[("m1".to_string(), true)], 4).unwrap();
        db.note_failed_flag_push("m1", 1, true).unwrap();
        db.record_pending_flag_pushes(&[("m1".to_string(), false)], 1).unwrap();
        let mut rows = db.pending_flag_pushes(0, 100).unwrap();
        rows.sort();
        assert_eq!(
            rows,
            vec![
                ("m1".to_string(), 1, false),
                ("m1".to_string(), 4, true),
                ("m2".to_string(), 1, true),
            ]
        );
        assert!(db.pending_flag_pushes(60_000, 100).unwrap().is_empty());
        let values = db.pending_flag_values(&["m1", "absent"]).unwrap();
        let mut m1 = values["m1"].clone();
        m1.sort();
        assert_eq!(m1, vec![(1, false), (4, true)]);
        assert!(!values.contains_key("absent"));
    }

    #[test]
    fn pending_flag_push_clears_only_the_value_that_was_sent() {
        let (_d, db) = open_db();
        db.record_pending_flag_pushes(&[("m1".to_string(), false)], 1).unwrap();
        db.clear_pending_flag_pushes(&["m1".to_string()], 1, true).unwrap();
        assert_eq!(db.pending_flag_pushes(0, 100).unwrap().len(), 1);
        db.clear_pending_flag_pushes(&["m1".to_string()], 4, false).unwrap();
        assert_eq!(db.pending_flag_pushes(0, 100).unwrap().len(), 1);
        db.clear_pending_flag_pushes(&["m1".to_string()], 1, false).unwrap();
        assert!(db.pending_flag_pushes(0, 100).unwrap().is_empty());
    }

    #[test]
    fn pending_flag_push_is_dropped_after_too_many_failures() {
        let (_d, db) = open_db();
        db.record_pending_flag_pushes(&[("m1".to_string(), true), ("m2".to_string(), true)], 1)
            .unwrap();
        for _ in 0..3 {
            db.note_failed_flag_push("m1", 1, true).unwrap();
        }
        db.note_failed_flag_push("m2", 1, false).unwrap();
        assert_eq!(db.drop_exhausted_flag_pushes(3).unwrap(), 1);
        assert_eq!(db.pending_flag_pushes(0, 100).unwrap(), vec![("m2".to_string(), 1, true)]);
    }

    #[test]
    fn pending_flag_push_is_dropped_only_when_it_is_very_old() {
        let (_d, db) = open_db();
        db.record_pending_flag_pushes(&[("m1".to_string(), true)], 1).unwrap();
        assert_eq!(db.drop_exhausted_flag_pushes(20).unwrap(), 0);
        assert_eq!(db.drop_stale_flag_pushes(60_000).unwrap(), 0);
        assert_eq!(db.pending_flag_pushes(0, 100).unwrap().len(), 1);
        assert_eq!(db.drop_stale_flag_pushes(-1).unwrap(), 1);
        assert!(db.pending_flag_pushes(0, 100).unwrap().is_empty());
    }

    #[test]
    fn upsert_inserts_then_updates() {
        let (_d, db) = open_db();
        let inserted = db
            .upsert_cached_message("a1", "inbox", Some("s"), None, None, None, 5, None, None)
            .unwrap();
        assert!(inserted, "first upsert reports inserted");
        let again = db
            .upsert_cached_message("a1", "inbox", Some("s2"), None, None, None, 6, None, None)
            .unwrap();
        assert!(!again, "second upsert reports update not insert");
        let msg = db.get_cached_message("a1").unwrap().unwrap();
        assert_eq!(msg.subject.as_deref(), Some("s2"));
        assert_eq!(msg.size, 6);
    }

    #[test]
    fn upsert_size_matches_stored_body_after_control_stripping() {
        let (_d, db) = open_db();
        let raw = "hi\u{1}\u{7}\r\nthere\u{1b}";
        db.upsert_cached_message("a1", "inbox", None, None, None, None, raw.len() as i64, Some(raw), None)
            .unwrap();
        let msg = db.get_cached_message("a1").unwrap().unwrap();
        assert_eq!(msg.body_text.as_deref(), Some("hi\r\nthere"));
        assert_eq!(msg.size, "hi\r\nthere".len() as i64);
        let meta = db.list_cached_message_meta("inbox").unwrap();
        let full = db.list_cached_messages("inbox").unwrap();
        assert_eq!(
            crate::message_render::rendered_size(&meta[0], &[]),
            crate::message_render::render_text(&full[0], &[]).len()
        );
    }

    #[test]
    fn upsert_preserves_flags_on_update() {
        let (_d, db) = open_db();
        insert(&db, "a1", "inbox");
        db.set_message_flags_by_id("a1", 3).unwrap();
        db.upsert_cached_message("a1", "inbox", Some("new"), None, None, None, 99, None, None)
            .unwrap();
        assert_eq!(db.get_message_flags_by_id("a1").unwrap(), 3);
    }

    #[test]
    fn upsert_sets_body_cached_only_with_body() {
        let (_d, db) = open_db();
        db.upsert_cached_message("a1", "inbox", None, None, None, None, 0, None, None)
            .unwrap();
        assert!(!db.body_cached("a1"));
        db.upsert_cached_message("a1", "inbox", None, None, None, None, 0, Some("hello"), None)
            .unwrap();
        assert!(db.body_cached("a1"));
        let msg = db.get_cached_message("a1").unwrap().unwrap();
        assert_eq!(msg.body_text.as_deref(), Some("hello"));
    }

    #[test]
    fn upsert_strips_c0_controls() {
        let (_d, db) = open_db();
        db.upsert_cached_message("a1", "inbox", Some("a\u{0001}b\tc"), None, None, None, 0, Some("x\u{0007}y"), None)
            .unwrap();
        let msg = db.get_cached_message("a1").unwrap().unwrap();
        assert_eq!(msg.subject.as_deref(), Some("ab\tc"));
        assert_eq!(msg.body_text.as_deref(), Some("xy"));
    }

    #[test]
    fn get_cached_message_missing_is_none() {
        let (_d, db) = open_db();
        assert!(db.get_cached_message("nope").unwrap().is_none());
    }

    #[test]
    fn get_cached_message_includes_uid() {
        let (_d, db) = open_db();
        insert(&db, "a1", "inbox");
        let uid = db.assign_uid_if_missing("inbox", "a1").unwrap();
        let msg = db.get_cached_message("a1").unwrap().unwrap();
        assert_eq!(msg.imap_uid, uid);
    }

    #[test]
    fn list_cached_messages_orders_by_uid_and_filters_folder() {
        let (_d, db) = open_db();
        insert(&db, "a1", "inbox");
        insert(&db, "a2", "inbox");
        insert(&db, "b1", "archive");
        let u1 = db.assign_uid_if_missing("inbox", "a1").unwrap();
        let u2 = db.assign_uid_if_missing("inbox", "a2").unwrap();
        assert!(u2 > u1);
        let inbox = db.list_cached_messages("inbox").unwrap();
        assert_eq!(inbox.len(), 2);
        assert_eq!(inbox[0].aster_id, "a1");
        assert_eq!(inbox[1].aster_id, "a2");
        let archive = db.list_cached_messages("archive").unwrap();
        assert_eq!(archive.len(), 1);
        assert_eq!(archive[0].aster_id, "b1");
    }

    #[test]
    fn envelope_nonce_pruning_keeps_the_newest_rows() {
        let (_d, db) = open_db();
        let insert = |n: i64| {
            db.with_conn(|conn| {
                conn.execute(
                    "INSERT INTO envelope_nonces (aster_id, nonce, first_seen) VALUES (?1, 'n', 0)",
                    [format!("id-{}", n)],
                )
            })
            .unwrap();
        };
        let remaining = || -> Vec<String> {
            db.with_conn(|conn| {
                let mut stmt = conn.prepare("SELECT aster_id FROM envelope_nonces ORDER BY rowid")?;
                let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
                rows.collect::<Result<Vec<_>, _>>()
            })
            .unwrap()
        };
        let prune = || db.with_conn(|conn| prune_envelope_nonces(conn, 10, 4)).unwrap();

        for n in 1..=14 {
            insert(n);
        }
        assert_eq!(prune(), 0, "under the slack nothing is scanned or deleted");
        assert_eq!(remaining().len(), 14);

        insert(15);
        assert_eq!(prune(), 5);
        let expected: Vec<String> = (6..=15).map(|n| format!("id-{}", n)).collect();
        assert_eq!(remaining(), expected);

        for n in 16..=40 {
            insert(n);
        }
        db.with_conn(|conn| conn.execute("DELETE FROM envelope_nonces WHERE aster_id IN ('id-38', 'id-39')", []))
            .unwrap();
        prune();
        let expected: Vec<String> = (29..=40)
            .filter(|n| *n != 38 && *n != 39)
            .map(|n| format!("id-{}", n))
            .collect();
        assert_eq!(remaining(), expected, "gaps never shrink the window below the newest rows");

        let plan: Vec<String> = db
            .with_conn(|conn| {
                let mut stmt = conn.prepare(&format!("EXPLAIN QUERY PLAN {}", ENVELOPE_NONCES_SPAN_SQL))?;
                let rows = stmt.query_map([], |r| r.get::<_, String>(3))?;
                rows.collect::<Result<Vec<_>, _>>()
            })
            .unwrap();
        assert!(!plan.iter().any(|step| step.starts_with("SCAN envelope_nonces")), "{:?}", plan);
    }

    #[test]
    fn sealed_and_bundle_scans_use_their_partial_indexes() {
        let (_d, db) = open_db();
        let placeholder = crate::sync::poller::RATCHET_PLACEHOLDER;
        let marker = crate::crypto::ratchet_recovery::SUBJECT_BUNDLE_MARKER;
        for (index, predicate) in [
            ("idx_message_cache_sealed_bodies", sealed_body_predicate()),
            ("idx_message_cache_bundle", body_starts_with_predicate(marker)),
        ] {
            let plan: Vec<String> = db
                .with_conn(|conn| {
                    let mut stmt = conn.prepare(&format!(
                        "EXPLAIN QUERY PLAN SELECT aster_id FROM message_cache WHERE {} ORDER BY created_at DESC LIMIT 10",
                        predicate
                    ))?;
                    let rows = stmt.query_map([], |r| r.get::<_, String>(3))?;
                    rows.collect::<Result<Vec<_>, _>>()
                })
                .unwrap();
            assert!(plan.iter().any(|step| step.contains(index)), "{}: {:?}", index, plan);
        }

        insert(&db, "plain", "inbox");
        insert(&db, "sealed", "inbox");
        insert(&db, "bundle", "inbox");
        db.update_cached_body("sealed", placeholder, None).unwrap();
        db.update_cached_body("bundle", &format!("{} rest", marker), None).unwrap();
        assert_eq!(db.list_ids_with_body(placeholder, 10).unwrap(), vec!["sealed".to_string()]);
        let bundles = db.list_bodies_starting_with(marker, 10).unwrap();
        assert_eq!(bundles.len(), 1);
        assert_eq!(bundles[0].0, "bundle");
    }

    #[test]
    fn list_cached_message_meta_omits_body() {
        let (_d, db) = open_db();
        insert(&db, "a1", "inbox");
        let meta = db.list_cached_message_meta("inbox").unwrap();
        assert_eq!(meta.len(), 1);
        assert!(meta[0].body_text.is_none());
        assert_eq!(meta[0].subject.as_deref(), Some("subj"));
    }

    #[test]
    fn write_batch_reports_real_results_when_the_commit_fails() {
        let (_d, db) = open_db();
        insert(&db, "c1", "inbox");
        insert(&db, "c2", "inbox");
        db.assign_uid_if_missing("inbox", "c1").unwrap();
        db.assign_uid_if_missing("inbox", "c2").unwrap();
        db.with_conn(|conn| {
            conn.execute_batch(
                "PRAGMA foreign_keys = ON;
                 CREATE TEMP TABLE fk_parent (id INTEGER PRIMARY KEY);
                 CREATE TEMP TABLE fk_child (parent INTEGER REFERENCES fk_parent(id) DEFERRABLE INITIALLY DEFERRED);
                 CREATE TEMP TRIGGER fail_on_flag_five AFTER UPDATE OF flags ON message_cache
                   WHEN NEW.flags = 5
                   BEGIN INSERT INTO fk_child (parent) VALUES (1); END;",
            )
        })
        .unwrap();
        let results = db.write_batch(|batch| {
            (
                batch.update_message_flags(1, "inbox", 5),
                batch.update_message_flags(2, "inbox", 4),
            )
        });
        assert!(results.0.is_err());
        assert!(results.1.is_ok());
        assert_eq!(db.get_cached_message("c1").unwrap().unwrap().flags, 0);
        assert_eq!(db.get_cached_message("c2").unwrap().unwrap().flags, 4);
    }

    #[test]
    fn write_batch_commits_every_write() {
        let (_d, db) = open_db();
        for id in ["b1", "b2", "b3"] {
            insert(&db, id, "inbox");
            db.assign_uid_if_missing("inbox", id).unwrap();
        }
        let moved_uid = db.write_batch(|batch| {
            batch.update_message_flags(1, "inbox", 5).unwrap();
            batch.set_message_keywords("b2", &["$Work".to_string()]).unwrap();
            batch.delete_message_by_uid(3, "inbox").unwrap();
            batch
                .upsert_cached_message("b1", "archive", Some("subj"), None, None, None, 0, None, None)
                .unwrap();
            batch.remove_uid_mapping(1, "inbox").unwrap();
            batch.assign_uid_if_missing("archive", "b1").unwrap()
        });
        assert_eq!(moved_uid, 1);
        let b1 = db.get_cached_message("b1").unwrap().unwrap();
        assert_eq!((b1.folder.as_str(), b1.flags, b1.imap_uid), ("archive", 5, 1));
        assert!(b1.body_text.is_some(), "a move must keep the cached body");
        assert_eq!(db.message_keywords("b2").unwrap(), vec!["$Work".to_string()]);
        assert!(db.get_cached_message("b3").unwrap().is_none());
        db.set_message_keywords("b2", &[]).unwrap();
        assert!(db.message_keywords("b2").unwrap().is_empty());
    }

    #[test]
    fn list_empty_folder_is_empty() {
        let (_d, db) = open_db();
        assert!(db.list_cached_messages("nothing").unwrap().is_empty());
        assert!(db.list_cached_message_meta("nothing").unwrap().is_empty());
    }

    #[test]
    fn count_cached_and_unread() {
        let (_d, db) = open_db();
        insert(&db, "a1", "inbox");
        insert(&db, "a2", "inbox");
        assert_eq!(db.count_cached_messages("inbox").unwrap(), 2);
        assert_eq!(db.count_unread_messages("inbox").unwrap(), 2);
        db.set_message_flags_by_id("a1", 1).unwrap();
        assert_eq!(db.count_unread_messages("inbox").unwrap(), 1);
        assert_eq!(db.count_cached_messages("empty").unwrap(), 0);
    }

    #[test]
    fn flags_get_set_roundtrip() {
        let (_d, db) = open_db();
        insert(&db, "a1", "inbox");
        assert_eq!(db.get_message_flags_by_id("a1").unwrap(), 0);
        db.set_message_flags_by_id("a1", 5).unwrap();
        assert_eq!(db.get_message_flags_by_id("a1").unwrap(), 5);
    }

    #[test]
    fn get_flags_missing_errors() {
        let (_d, db) = open_db();
        assert!(db.get_message_flags_by_id("missing").is_err());
    }

    #[test]
    fn update_message_flags_by_uid() {
        let (_d, db) = open_db();
        insert(&db, "a1", "inbox");
        let uid = db.assign_uid_if_missing("inbox", "a1").unwrap();
        db.update_message_flags(uid as i64, "inbox", 7).unwrap();
        assert_eq!(db.get_message_flags_by_id("a1").unwrap(), 7);
    }

    #[test]
    fn update_message_flags_unknown_uid_is_noop() {
        let (_d, db) = open_db();
        db.update_message_flags(999, "inbox", 7).unwrap();
    }

    #[test]
    fn list_all_message_ids_returns_all() {
        let (_d, db) = open_db();
        insert(&db, "a1", "inbox");
        insert(&db, "a2", "archive");
        let ids = db.list_all_message_ids().unwrap();
        assert_eq!(ids.len(), 2);
        assert!(ids.contains(&"a1".to_string()));
        assert!(ids.contains(&"a2".to_string()));
    }

    #[test]
    fn delete_message_by_aster_id_removes_cache_and_uid() {
        let (_d, db) = open_db();
        insert(&db, "a1", "inbox");
        db.assign_uid_if_missing("inbox", "a1").unwrap();
        db.delete_message_by_aster_id("a1").unwrap();
        assert!(db.get_cached_message("a1").unwrap().is_none());
        assert_eq!(db.max_uid("inbox").unwrap(), 0);
    }

    #[test]
    fn delete_message_by_aster_id_missing_is_noop() {
        let (_d, db) = open_db();
        db.delete_message_by_aster_id("nope").unwrap();
    }

    #[test]
    fn delete_message_by_uid_removes_both() {
        let (_d, db) = open_db();
        insert(&db, "a1", "inbox");
        let uid = db.assign_uid_if_missing("inbox", "a1").unwrap();
        db.delete_message_by_uid(uid as i64, "inbox").unwrap();
        assert!(db.get_cached_message("a1").unwrap().is_none());
    }

    #[test]
    fn delete_message_by_uid_unknown_is_noop() {
        let (_d, db) = open_db();
        db.delete_message_by_uid(123, "inbox").unwrap();
    }

    #[test]
    fn uid_next_does_not_move_backwards_after_expunge() {
        let (_d, db) = open_db();
        assert_eq!(db.uid_next("inbox").unwrap(), 1);
        insert(&db, "a1", "inbox");
        insert(&db, "a2", "inbox");
        db.assign_uid_if_missing("inbox", "a1").unwrap();
        let top = db.assign_uid_if_missing("inbox", "a2").unwrap();
        assert_eq!(db.uid_next("inbox").unwrap(), top + 1);
        db.delete_message_by_uid(top as i64, "inbox").unwrap();
        assert_eq!(db.max_uid("inbox").unwrap(), top - 1);
        assert_eq!(db.uid_next("inbox").unwrap(), top + 1);
        insert(&db, "a3", "inbox");
        assert_eq!(db.assign_uid_if_missing("inbox", "a3").unwrap(), top + 1);
    }

    #[test]
    fn remove_uid_mapping_drops_only_uid() {
        let (_d, db) = open_db();
        insert(&db, "a1", "inbox");
        let uid = db.assign_uid_if_missing("inbox", "a1").unwrap();
        db.remove_uid_mapping(uid as i64, "inbox").unwrap();
        assert_eq!(db.max_uid("inbox").unwrap(), 0);
        assert!(db.get_cached_message("a1").unwrap().is_some());
    }

    #[test]
    fn assign_uid_is_stable_for_same_message() {
        let (_d, db) = open_db();
        insert(&db, "a1", "inbox");
        let first = db.assign_uid_if_missing("inbox", "a1").unwrap();
        let second = db.assign_uid_if_missing("inbox", "a1").unwrap();
        assert_eq!(first, second);
    }

    #[test]
    fn assign_uid_never_reused_after_delete() {
        let (_d, db) = open_db();
        insert(&db, "a", "inbox");
        let uid_a = db.assign_uid_if_missing("inbox", "a").unwrap();
        db.delete_message_by_aster_id("a").unwrap();
        insert(&db, "b", "inbox");
        let uid_b = db.assign_uid_if_missing("inbox", "b").unwrap();
        assert!(uid_b > uid_a, "uid {} must exceed retired uid {}", uid_b, uid_a);
    }

    #[test]
    fn assign_uid_monotonic_and_per_folder() {
        let (_d, db) = open_db();
        insert(&db, "i1", "inbox");
        insert(&db, "i2", "inbox");
        insert(&db, "ar1", "archive");
        let i1 = db.assign_uid_if_missing("inbox", "i1").unwrap();
        let i2 = db.assign_uid_if_missing("inbox", "i2").unwrap();
        let ar1 = db.assign_uid_if_missing("archive", "ar1").unwrap();
        assert!(i2 > i1);
        assert_eq!(i1, 1);
        assert_eq!(i2, 2);
        assert_eq!(ar1, 1, "archive has an independent counter");
    }

    #[test]
    fn assign_uid_high_water_mark_persists_across_reopen() {
        let dir = tempfile::tempdir().unwrap();
        let key = [11u8; 32];
        let uid_a;
        {
            let db = Database::open_with_key(dir.path(), &key).unwrap();
            insert(&db, "a", "inbox");
            uid_a = db.assign_uid_if_missing("inbox", "a").unwrap();
            db.delete_message_by_aster_id("a").unwrap();
        }
        let db2 = Database::open_with_key(dir.path(), &key).unwrap();
        insert(&db2, "b", "inbox");
        let uid_b = db2.assign_uid_if_missing("inbox", "b").unwrap();
        assert!(uid_b > uid_a, "high-water mark must survive reopen");
    }

    #[test]
    fn set_folder_if_changed_moves_and_drops_old_uid() {
        let (_d, db) = open_db();
        insert(&db, "a1", "inbox");
        db.assign_uid_if_missing("inbox", "a1").unwrap();
        db.set_folder_if_changed("a1", "archive").unwrap();
        let msg = db.get_cached_message("a1").unwrap().unwrap();
        assert_eq!(msg.folder, "archive");
        assert_eq!(db.max_uid("inbox").unwrap(), 0, "stale old-folder uid must be removed");
        assert!(db.list_cached_messages("inbox").unwrap().is_empty());
        assert_eq!(db.list_cached_messages("archive").unwrap().len(), 1);
    }

    #[test]
    fn set_folder_if_changed_noop_when_same() {
        let (_d, db) = open_db();
        insert(&db, "a1", "inbox");
        let uid = db.assign_uid_if_missing("inbox", "a1").unwrap();
        db.set_folder_if_changed("a1", "inbox").unwrap();
        assert_eq!(db.max_uid("inbox").unwrap(), uid, "no-op must not drop the uid");
    }

    #[test]
    fn max_uid_empty_is_zero() {
        let (_d, db) = open_db();
        assert_eq!(db.max_uid("inbox").unwrap(), 0);
    }

    #[test]
    fn sync_state_get_set_and_missing() {
        let (_d, db) = open_db();
        assert!(db.get_sync_state("k").unwrap().is_none());
        db.set_sync_state("k", "v1").unwrap();
        assert_eq!(db.get_sync_state("k").unwrap().as_deref(), Some("v1"));
        db.set_sync_state("k", "v2").unwrap();
        assert_eq!(db.get_sync_state("k").unwrap().as_deref(), Some("v2"));
    }

    #[test]
    fn update_message_thread_and_msgid_coalesces() {
        let (_d, db) = open_db();
        insert(&db, "a1", "inbox");
        db.update_message_thread_and_msgid("a1", Some("t1"), Some("m1")).unwrap();
        let msg = db.get_cached_message("a1").unwrap().unwrap();
        assert_eq!(msg.thread_id.as_deref(), Some("t1"));
        db.update_message_thread_and_msgid("a1", None, Some("m2")).unwrap();
        let msg = db.get_cached_message("a1").unwrap().unwrap();
        assert_eq!(msg.thread_id.as_deref(), Some("t1"), "null thread keeps prior value");
    }

    fn put_mail(db: &Database, id: &str, subject: &str, headers: Option<&str>) {
        db.upsert_cached_message(id, "inbox", Some(subject), None, None, None, 1, None, headers).unwrap();
    }

    fn put_headed(db: &Database, id: &str, headers: Option<&str>) {
        put_mail(db, id, "s", headers);
    }

    fn thread_of(db: &Database, id: &str) -> String {
        let msg = db.get_cached_message(id).unwrap().unwrap();
        msg.thread_id.unwrap_or(msg.aster_id)
    }

    fn thread_changes(db: &Database, since: i64) -> Vec<(String, String)> {
        db.jmap_changes_since("Thread", since).unwrap().0
    }

    fn thread_key_count(db: &Database, id: &str) -> i64 {
        db.with_conn(|c| {
            c.query_row("SELECT COUNT(*) FROM message_thread_key WHERE aster_id = ?1", [id], |r| r.get(0))
        })
        .unwrap()
    }

    #[test]
    fn upsert_puts_a_reply_and_its_original_in_one_thread_in_either_order() {
        let (_d, db) = open_db();
        put_mail(&db, "reply1", "Re: Lunch", Some(r#"{"message_id":"<r1@x.test>","references":"<o1@x.test>"}"#));
        put_mail(&db, "orig1", "Lunch", Some(r#"{"message_id":"<o1@x.test>"}"#));
        put_mail(&db, "orig2", "Budget", Some(r#"{"message_id":"<o2@x.test>"}"#));
        put_mail(&db, "reply2", "RE: [team] Budget", Some(r#"{"message_id":"<r2@x.test>","in_reply_to":"<o2@x.test>"}"#));
        put_headed(&db, "bare", Some("{}"));
        put_headed(&db, "none", None);
        assert_eq!(thread_of(&db, "orig1"), "reply1");
        assert_eq!(thread_of(&db, "reply1"), "reply1");
        assert_eq!(thread_of(&db, "orig2"), "orig2");
        assert_eq!(thread_of(&db, "reply2"), "orig2");
        assert_eq!(thread_of(&db, "bare"), "bare");
        assert_eq!(thread_of(&db, "none"), "none");
    }

    #[test]
    fn a_shared_reference_with_a_different_subject_starts_its_own_thread() {
        let (_d, db) = open_db();
        put_mail(&db, "orig", "Lunch", Some(r#"{"message_id":"<o@x.test>"}"#));
        put_mail(&db, "other", "Re: Budget", Some(r#"{"message_id":"<b@x.test>","references":"<o@x.test>"}"#));
        put_mail(&db, "reply", "Re: Lunch", Some(r#"{"message_id":"<r@x.test>","references":"<o@x.test> <b@x.test>"}"#));
        assert_eq!(thread_of(&db, "other"), "other");
        assert_eq!(thread_of(&db, "reply"), "orig");
    }

    #[test]
    fn mail_apps_hear_about_messages_that_change_conversation() {
        let (_d, db) = open_db();
        let token = Some(r#"{"server_thread":"t1"}"#);
        put_mail(&db, "sent", "Lunch", token);
        put_mail(&db, "one", "", token);
        put_mail(&db, "two", "", token);
        assert_eq!(thread_of(&db, "two"), "one");
        let emails = db.jmap_state_get("Email").unwrap();
        let threads = db.jmap_state_get("Thread").unwrap();
        db.update_cached_subject("one", "Re: Lunch").unwrap();
        assert_eq!(thread_of(&db, "one"), "sent");
        assert_eq!(thread_of(&db, "two"), "sent");
        let changed = |ty: &str, since: i64| {
            let mut entries: Vec<String> =
                db.jmap_changes_since(ty, since).unwrap().0.iter().map(|entry| format!("{entry:?}")).collect();
            entries.sort();
            entries.join(" ")
        };
        let moved = changed("Email", emails);
        assert!(moved.contains("one") && moved.contains("two") && !moved.contains("sent"), "{moved}");
        let conversations = changed("Thread", threads);
        assert!(conversations.contains("destroyed") && conversations.contains("sent"), "{conversations}");
        let settled = (db.jmap_state_get("Email").unwrap(), db.jmap_state_get("Thread").unwrap());
        db.update_cached_subject("one", "Re: Lunch").unwrap();
        assert_eq!((db.jmap_state_get("Email").unwrap(), db.jmap_state_get("Thread").unwrap()), settled);
    }

    #[test]
    fn a_thread_that_is_set_survives_later_upserts_with_different_headers() {
        let (_d, db) = open_db();
        put_headed(&db, "other", Some(r#"{"message_id":"<other@x.test>"}"#));
        put_headed(&db, "m", Some(r#"{"message_id":"<m@x.test>"}"#));
        assert_eq!(thread_of(&db, "m"), "m");
        let thread_state = db.jmap_state_get("Thread").unwrap();
        put_headed(&db, "m", Some(r#"{"message_id":"<m@x.test>","references":"<other@x.test>"}"#));
        assert_eq!(thread_of(&db, "m"), "m");
        assert_eq!(thread_of(&db, "other"), "other");
        assert_eq!(db.jmap_state_get("Thread").unwrap(), thread_state);
    }

    #[test]
    fn new_threads_and_new_members_are_reported_to_clients() {
        let (_d, db) = open_db();
        let start = db.jmap_state_get("Thread").unwrap();
        put_mail(&db, "orig", "Lunch", Some(r#"{"message_id":"<o@x.test>"}"#));
        assert_eq!(thread_changes(&db, start), [("orig".to_string(), "created".to_string())]);
        let after_orig = db.jmap_state_get("Thread").unwrap();
        put_mail(&db, "reply", "Re: Lunch", Some(r#"{"message_id":"<r@x.test>","in_reply_to":"<o@x.test>"}"#));
        assert_eq!(thread_changes(&db, after_orig), [("orig".to_string(), "updated".to_string())]);
    }

    #[test]
    fn deleting_messages_updates_then_destroys_their_thread() {
        let (_d, db) = open_db();
        put_mail(&db, "orig", "Lunch", Some(r#"{"message_id":"<o@x.test>"}"#));
        put_mail(&db, "reply", "Re: Lunch", Some(r#"{"message_id":"<r@x.test>","references":"<o@x.test>"}"#));
        assert!(thread_key_count(&db, "reply") > 0);
        let before = db.jmap_state_get("Thread").unwrap();
        db.delete_message_by_aster_id("orig").unwrap();
        assert_eq!(thread_changes(&db, before), [("orig".to_string(), "updated".to_string())]);
        assert_eq!(thread_key_count(&db, "orig"), 0);
        let before = db.jmap_state_get("Thread").unwrap();
        db.delete_message_by_aster_id("reply").unwrap();
        assert_eq!(thread_changes(&db, before), [("orig".to_string(), "destroyed".to_string())]);
        assert_eq!(thread_key_count(&db, "reply"), 0);
    }

    #[test]
    fn a_message_id_from_the_column_matches_references_in_any_case_or_brackets() {
        let (_d, db) = open_db();
        put_mail(&db, "orig", "Lunch", Some("{}"));
        db.update_message_thread_and_msgid("orig", None, Some("Root@Example.test")).unwrap();
        put_mail(&db, "reply", "Re: Lunch", Some(r#"{"references":" <root@EXAMPLE.test> "}"#));
        assert_eq!(thread_of(&db, "reply"), "orig");
    }

    #[test]
    fn a_huge_references_header_stores_a_bounded_number_of_keys() {
        let (_d, db) = open_db();
        let refs: Vec<String> = (0..20_000).map(|n| format!("<m{}@x.test>", n)).collect();
        let headers = serde_json::json!({"message_id": "<big@x.test>", "references": refs.join(" ")}).to_string();
        put_mail(&db, "big", "Lunch", Some(&headers));
        let count = thread_key_count(&db, "big");
        assert!(count > 0 && count <= crate::threading::MAX_THREAD_KEYS as i64, "{}", count);
    }

    #[test]
    fn opening_an_older_database_indexes_keys_without_moving_threads() {
        let dir = tempfile::tempdir().unwrap();
        {
            let db = Database::open_with_key(dir.path(), &[7u8; 32]).unwrap();
            put_headed(&db, "orig", Some(r#"{"message_id":"<o@x.test>"}"#));
            put_headed(&db, "reply", Some(r#"{"message_id":"<r@x.test>","references":"<o@x.test>"}"#));
            db.with_conn(|c| {
                c.execute_batch(
                    "UPDATE message_cache SET thread_id = NULL;
                     DELETE FROM message_thread_key;
                     PRAGMA user_version = 3;",
                )
            })
            .unwrap();
        }
        let db = Database::open_with_key(dir.path(), &[7u8; 32]).unwrap();
        let revision: i64 = db.with_conn(|c| c.query_row("PRAGMA user_version", [], |r| r.get(0))).unwrap();
        assert_eq!(revision, NOTE_RECHECK_REVISION);
        assert_eq!(thread_of(&db, "orig"), "orig");
        assert_eq!(thread_of(&db, "reply"), "reply");
        assert!(thread_key_count(&db, "orig") > 0 && thread_key_count(&db, "reply") > 0);
        let states = (db.jmap_state_get("Email").unwrap(), db.jmap_state_get("Thread").unwrap());
        drop(db);

        let db = Database::open_with_key(dir.path(), &[7u8; 32]).unwrap();
        assert_eq!(states, (db.jmap_state_get("Email").unwrap(), db.jmap_state_get("Thread").unwrap()));
        put_headed(&db, "late", Some(r#"{"message_id":"<l@x.test>","references":"<o@x.test> <r@x.test>"}"#));
        assert_eq!(thread_of(&db, "late"), "orig");
        assert_eq!(thread_of(&db, "reply"), "reply");
    }

    #[test]
    fn find_aster_id_by_message_id_uses_column_then_headers() {
        let (_d, db) = open_db();
        insert(&db, "a1", "inbox");
        db.update_message_thread_and_msgid("a1", None, Some("col@x.test")).unwrap();
        db.upsert_cached_message("a2", "inbox", Some("s"), None, None, None, 1, None, Some(r#"{"message_id":"<json@x.test>"}"#))
            .unwrap();
        assert_eq!(db.find_aster_id_by_message_id("<col@x.test>").as_deref(), Some("a1"));
        assert_eq!(db.find_aster_id_by_message_id("json@x.test").as_deref(), Some("a2"));
        assert_eq!(db.find_aster_id_by_message_id("<json@x.test>").as_deref(), Some("a2"));
        assert!(db.find_aster_id_by_message_id("missing@x.test").is_none());
    }

    #[test]
    fn find_uid_by_message_id_only_answers_for_the_folder_holding_the_message() {
        let (_d, db) = open_db();
        insert(&db, "a1", "archive");
        db.update_message_thread_and_msgid("a1", None, Some("col@x.test")).unwrap();
        let uid = db.assign_uid_if_missing("archive", "a1").unwrap();
        db.upsert_cached_message("a2", "inbox", Some("s"), None, None, None, 1, None, Some(r#"{"message_id":"<json@x.test>"}"#))
            .unwrap();
        let other = db.assign_uid_if_missing("inbox", "a2").unwrap();

        assert_eq!(db.find_uid_by_message_id_in_folder("archive", "<col@x.test>"), Some(uid));
        assert_eq!(db.find_uid_by_message_id_in_folder("archive", "col@x.test"), Some(uid));
        assert_eq!(db.find_uid_by_message_id_in_folder("inbox", "<col@x.test>"), None);
        assert_eq!(db.find_uid_by_message_id_in_folder("inbox", "json@x.test"), Some(other));
        assert_eq!(db.find_uid_by_message_id_in_folder("archive", "<json@x.test>"), None);
        assert_eq!(db.find_uid_by_message_id_in_folder("archive", "missing@x.test"), None);
        assert_eq!(db.find_uid_by_message_id_in_folder("archive", " "), None);
    }

    #[test]
    fn an_append_pin_blocks_only_writes_decided_before_the_append() {
        let (_d, db) = open_db();
        let before = std::time::Instant::now();
        db.pin_appended("a1", "archive");

        assert_eq!(db.unless_listing_predates_append("a1", "inbox", before, || 1), None);
        assert_eq!(db.unless_listing_predates_append("a1", "archive", before, || 1), Some(1));
        assert_eq!(db.unless_listing_predates_append("other", "inbox", before, || 1), Some(1));
        assert_eq!(db.unless_appended_since("a1", before, || 1), None);
        assert_eq!(db.unless_appended_since("other", before, || 1), Some(1));

        std::thread::sleep(std::time::Duration::from_millis(20));
        let after = std::time::Instant::now();
        assert_eq!(db.unless_listing_predates_append("a1", "inbox", after, || 1), Some(1));
        assert_eq!(db.unless_appended_since("a1", after, || 1), Some(1));
    }

    #[test]
    fn a_sweep_keeps_pins_a_running_sync_pass_still_needs() {
        let start = std::time::Instant::now();
        let pin = |at| AppendPin { folder: "drafts".to_string(), at };
        let later = start + std::time::Duration::from_secs(5);
        let swept_at = later + APPEND_PIN_TTL + std::time::Duration::from_secs(1);
        let fresh = || {
            HashMap::from([
                ("before-pass".to_string(), pin(start)),
                ("during-pass".to_string(), pin(later)),
            ])
        };

        let mut pins = fresh();
        sweep_append_pins(&mut pins, swept_at, &[]);
        assert!(pins.is_empty());

        let mut pins = fresh();
        sweep_append_pins(&mut pins, swept_at, &[start + std::time::Duration::from_secs(1)]);
        assert_eq!(pins.keys().collect::<Vec<_>>(), vec!["during-pass"]);
    }

    #[test]
    fn a_stuck_sync_pass_gives_up_its_pins() {
        let start = std::time::Instant::now();
        let pin = |at| AppendPin { folder: "drafts".to_string(), at };
        let stuck_pass = start + std::time::Duration::from_secs(1);
        let later = start + std::time::Duration::from_secs(5);
        let stuck_at = stuck_pass + STUCK_SYNC_PASS_AFTER;
        let live_pass = stuck_at - std::time::Duration::from_secs(60);
        let mut pins = HashMap::from([
            ("before-pass".to_string(), pin(start)),
            ("during-pass".to_string(), pin(later)),
            ("during-live-pass".to_string(), pin(live_pass)),
        ]);

        let dropped = sweep_append_pins(&mut pins, stuck_at + APPEND_PIN_TTL, &[stuck_pass, live_pass]);

        assert_eq!(pins.keys().collect::<Vec<_>>(), vec!["during-live-pass"]);
        assert_eq!(dropped, Some(later));
    }

    #[test]
    fn writes_a_dropped_pin_guarded_are_skipped() {
        let (_d, db) = open_db();
        let start = std::time::Instant::now();
        let pass = db.begin_sync_pass();
        db.pin_appended("a1", "drafts");
        let swept_at = pass.started() + STUCK_SYNC_PASS_AFTER + APPEND_PIN_TTL;
        db.sweep_append_pins(&mut db.append_pins.lock().unwrap(), swept_at);

        assert_eq!(db.unless_appended_since("a1", pass.started(), || 1), None);
        assert_eq!(db.unless_appended_since("other", pass.started(), || 1), None);
        assert_eq!(db.unless_listing_predates_append("other", "inbox", start, || 1), None);
        let after = std::time::Instant::now();
        assert_eq!(db.unless_appended_since("other", after, || 1), Some(1));
        assert_eq!(db.unless_listing_predates_append("other", "inbox", after, || 1), Some(1));
    }

    #[test]
    fn pins_kept_by_a_sweep_wait_for_the_map_to_double() {
        let (_d, db) = open_db();
        let _pass = db.begin_sync_pass();
        for i in 0..=APPEND_PIN_SWEEP_LEN {
            db.pin_appended(&format!("a{}", i), "inbox");
        }
        assert_eq!(db.append_pin_sweep_len(), 2 * APPEND_PIN_SWEEP_LEN);
    }

    #[test]
    fn a_sync_pass_is_tracked_until_its_guard_drops() {
        let (_d, db) = open_db();
        assert_eq!(db.oldest_sync_pass(), None);
        let first = db.begin_sync_pass();
        std::thread::sleep(std::time::Duration::from_millis(5));
        let second = db.begin_sync_pass();
        assert_eq!(db.oldest_sync_pass(), Some(first.started()));
        drop(first);
        assert_eq!(db.oldest_sync_pass(), Some(second.started()));
        drop(second);
        assert_eq!(db.oldest_sync_pass(), None);
    }

    #[test]
    fn seed_jmap_mailboxes_idempotent() {
        let (_d, db) = open_db();
        db.seed_jmap_mailboxes().unwrap();
        db.seed_jmap_mailboxes().unwrap();
        let boxes = db.list_jmap_mailboxes().unwrap();
        assert_eq!(boxes.len(), 6);
        assert_eq!(boxes[0].name, "Inbox");
        assert_eq!(boxes[0].folder_label, "inbox");
    }

    #[test]
    fn jmap_state_get_default_and_bump() {
        let (_d, db) = open_db();
        assert_eq!(db.jmap_state_get("Email").unwrap(), 0);
        assert_eq!(db.jmap_state_bump("Email").unwrap(), 1);
        assert_eq!(db.jmap_state_bump("Email").unwrap(), 2);
        assert_eq!(db.jmap_state_get("Email").unwrap(), 2);
        assert_eq!(db.jmap_state_get("Mailbox").unwrap(), 0);
    }

    #[test]
    fn jmap_change_log_and_changes_since() {
        let (_d, db) = open_db();
        let s1 = db.jmap_state_bump("Email").unwrap();
        db.jmap_change_log_append("Email", s1, "obj1", "created").unwrap();
        let s2 = db.jmap_state_bump("Email").unwrap();
        db.jmap_change_log_append("Email", s2, "obj2", "updated").unwrap();
        let (entries, new_state, too_old, has_more) = db.jmap_changes_since("Email", 0).unwrap();
        assert!(!too_old);
        assert!(!has_more);
        assert_eq!(new_state, s2);
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0], ("obj1".to_string(), "created".to_string()));
        assert_eq!(entries[1], ("obj2".to_string(), "updated".to_string()));
    }

    #[test]
    fn jmap_changes_since_latest_is_empty() {
        let (_d, db) = open_db();
        let s1 = db.jmap_state_bump("Email").unwrap();
        db.jmap_change_log_append("Email", s1, "obj1", "created").unwrap();
        let (entries, new_state, too_old, _) = db.jmap_changes_since("Email", s1).unwrap();
        assert!(entries.is_empty());
        assert!(!too_old);
        assert_eq!(new_state, s1);
    }

    #[test]
    fn a_large_batch_is_spread_over_states_a_client_can_page_through() {
        let (_d, db) = open_db();
        let ids: Vec<String> = (0..250).map(|i| format!("m{i}")).collect();
        let refs: Vec<&str> = ids.iter().map(String::as_str).collect();
        let last = db.jmap_record_updated_batch("Email", &refs).unwrap();
        assert_eq!(last, 3, "250 ids need three states of at most 100");
        assert_eq!(db.jmap_state_get("Email").unwrap(), 3);

        let mut since = 0;
        let mut seen = Vec::new();
        loop {
            let (entries, new_state, too_old, has_more) =
                db.jmap_changes_since_limited("Email", since, 100).unwrap();
            assert!(!too_old);
            assert!(entries.len() <= 100, "a page may not exceed maxChanges");
            seen.extend(entries.into_iter().map(|(id, _)| id));
            since = new_state;
            if !has_more {
                break;
            }
        }
        assert_eq!(since, 3);
        assert_eq!(seen, ids);
    }

    #[test]
    fn an_empty_batch_still_moves_the_state() {
        let (_d, db) = open_db();
        assert_eq!(db.jmap_record_updated_batch("Email", &[]).unwrap(), 1);
        assert_eq!(db.jmap_state_get("Email").unwrap(), 1);
    }

    #[test]
    fn a_state_larger_than_max_changes_cannot_be_calculated() {
        let (_d, db) = open_db();
        let s1 = db.jmap_state_bump("Email").unwrap();
        for id in ["a", "b", "c"] {
            db.jmap_change_log_append("Email", s1, id, "created").unwrap();
        }
        let s2 = db.jmap_state_bump("Email").unwrap();
        db.jmap_change_log_append("Email", s2, "d", "created").unwrap();

        let (entries, _, too_old, has_more) = db.jmap_changes_since_limited("Email", 0, 2).unwrap();
        assert!(too_old, "the first state alone has three changes");
        assert!(entries.is_empty());
        assert!(!has_more);

        let (entries, new_state, too_old, has_more) = db.jmap_changes_since_limited("Email", 0, 3).unwrap();
        assert!(!too_old);
        assert_eq!(entries.len(), 3);
        assert_eq!(new_state, s1);
        assert!(has_more);

        let (entries, _, too_old, _) = db.jmap_changes_since_limited("Email", s1, 1).unwrap();
        assert!(!too_old);
        assert_eq!(entries, vec![("d".to_string(), "created".to_string())]);
    }

    #[test]
    fn jmap_blob_put_get_and_gc() {
        let (_d, db) = open_db();
        db.jmap_blob_put("blob1", b"hello", Some("text/plain")).unwrap();
        let got = db.jmap_blob_get("blob1").unwrap().unwrap();
        assert_eq!(got.0, b"hello");
        assert_eq!(got.1.as_deref(), Some("text/plain"));
        assert!(db.jmap_blob_get("missing").unwrap().is_none());
        let removed = db.jmap_blob_gc(-1).unwrap();
        assert_eq!(removed, 1);
        assert!(db.jmap_blob_get("blob1").unwrap().is_none());
    }

    #[test]
    fn jmap_blob_gc_keeps_recent() {
        let (_d, db) = open_db();
        db.jmap_blob_put("blob1", b"x", None).unwrap();
        let removed = db.jmap_blob_gc(100000).unwrap();
        assert_eq!(removed, 0);
        assert!(db.jmap_blob_get("blob1").unwrap().is_some());
    }

    #[test]
    fn jmap_record_sync_batch_logs_ids() {
        let (_d, db) = open_db();
        let state = db.jmap_record_sync_batch("Email", &["x1", "x2"]).unwrap();
        assert_eq!(state, 1);
        let (entries, _, _, _) = db.jmap_changes_since("Email", 0).unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].1, "created");
    }

    #[test]
    fn replay_check_records_and_tracks_re_encryption() {
        let (_d, db) = open_db();
        assert!(db.replay_check_and_record("a1", "nonce1").unwrap());
        assert!(db.replay_check_and_record("a1", "nonce1").unwrap(), "same nonce is allowed");
        assert!(db.replay_check_and_record("a1", "nonce2").unwrap(), "re-encryption rotates the nonce and must not lock the item out");
        assert!(db.replay_check_and_record("a1", "nonce2").unwrap(), "the rotated nonce becomes the recorded one");
    }

    #[test]
    fn replay_check_refuses_an_envelope_that_was_already_superseded() {
        let (_d, db) = open_db();
        assert!(db.replay_check_and_record("a1", "nonce1").unwrap());
        assert!(db.replay_check_and_record("a1", "nonce2").unwrap());
        assert!(db.replay_check_and_record("a1", "nonce3").unwrap());
        assert!(!db.replay_check_and_record("a1", "nonce1").unwrap(), "an older envelope must not come back");
        assert!(!db.replay_check_and_record("a1", "nonce2").unwrap(), "every superseded envelope stays refused");
        assert!(db.replay_check_and_record("a1", "nonce3").unwrap(), "the current envelope is still accepted");
        assert!(db.replay_check_and_record("a2", "nonce1").unwrap(), "another message is judged by its own history");
        db.repair_cache().unwrap();
        assert!(db.replay_check_and_record("a1", "nonce1").unwrap(), "a rebuilt cache starts a new history");
    }

    #[test]
    fn replay_check_reports_a_failed_lookup_instead_of_accepting() {
        let (_d, db) = open_db();
        assert!(db.replay_check_and_record("a1", "nonce1").unwrap());
        db.with_conn(|conn| {
            conn.execute_batch("DROP TABLE envelope_nonces")?;
            Ok(())
        })
        .unwrap();
        assert!(db.replay_check_and_record("a1", "nonce0").is_err());
    }

    #[test]
    fn fts_search_and_snippet() {
        let (_d, db) = open_db();
        db.upsert_cached_message("a1", "inbox", Some("Hello World"), Some("alice@x"), None, Some("2026-01-01"), 0, Some("the quick brown fox"), None)
            .unwrap();
        let hits = db.fts_search("quick", 10).unwrap();
        assert_eq!(hits, vec!["a1".to_string()]);
        assert!(db.fts_search("", 10).unwrap().is_empty());
        assert!(db.fts_search("nonexistentword", 10).unwrap().is_empty());
        let snip = db.fts_snippet("a1", "quick").unwrap();
        assert!(snip.is_some());
        assert!(db.fts_snippet("a1", "").unwrap().is_none());
    }

    fn fts_subject(db: &Database, aster_id: &str) -> Option<String> {
        db.with_conn(|conn| {
            conn.query_row(
                "SELECT subject FROM message_fts WHERE aster_id = ?1",
                [aster_id],
                |r| r.get(0),
            )
            .optional()
        })
        .unwrap()
    }

    fn mark_fts_row(db: &Database, aster_id: &str) {
        db.with_conn(|conn| {
            conn.execute(
                "UPDATE message_fts SET subject = 'untouched' WHERE aster_id = ?1",
                [aster_id],
            )
        })
        .unwrap();
    }

    fn fts_rowids_match_cache(db: &Database) -> bool {
        db.with_conn(|conn| {
            conn.query_row(
                "SELECT (SELECT COUNT(*) FROM message_fts) = (SELECT COUNT(*) FROM message_cache)
                    AND (SELECT COUNT(*) FROM message_fts f
                         JOIN message_cache c ON c.rowid = f.rowid AND c.aster_id = f.aster_id)
                        = (SELECT COUNT(*) FROM message_cache)",
                [],
                |r| r.get(0),
            )
        })
        .unwrap()
    }

    #[test]
    fn fts_untouched_by_non_text_updates() {
        let (_d, db) = open_db();
        insert(&db, "a1", "inbox");
        mark_fts_row(&db, "a1");

        db.set_message_flags_by_id("a1", 3).unwrap();
        db.set_folder_if_changed("a1", "archive").unwrap();
        db.with_conn(|conn| {
            conn.execute(
                "UPDATE message_cache SET attachments_state = 2, attachment_attempts = 1 WHERE aster_id = 'a1'",
                [],
            )
        })
        .unwrap();
        db.upsert_cached_message("a1", "archive", Some("subj"), Some("from@x"), Some("to@x"), Some("2026-01-02"), 11, Some("body"), Some("headers"))
            .unwrap();

        assert_eq!(fts_subject(&db, "a1").as_deref(), Some("untouched"));
    }

    #[test]
    fn fts_follows_text_updates_and_deletes() {
        let (_d, db) = open_db();
        insert(&db, "a1", "inbox");
        insert(&db, "a2", "inbox");
        db.upsert_cached_message("a1", "inbox", Some("quarterly report"), Some("from@x"), Some("to@x"), Some("2026-01-01"), 10, None, None)
            .unwrap();
        assert_eq!(db.fts_search("quarterly", 10).unwrap(), vec!["a1".to_string()]);
        db.update_cached_body("a2", "lighthouse keeper", None).unwrap();
        assert_eq!(db.fts_search("lighthouse", 10).unwrap(), vec!["a2".to_string()]);
        assert_eq!(fts_subject(&db, "a1").as_deref(), Some("quarterly report"));

        db.delete_message_by_aster_id("a1").unwrap();
        assert!(fts_subject(&db, "a1").is_none());
        assert!(db.fts_search("quarterly", 10).unwrap().is_empty());
        assert!(fts_rowids_match_cache(&db));
    }

    #[test]
    fn legacy_fts_triggers_are_migrated() {
        let dir = tempfile::tempdir().unwrap();
        let key = [7u8; 32];
        let db = Database::open_with_key(dir.path(), &key).unwrap();
        insert(&db, "a1", "inbox");
        insert(&db, "a2", "inbox");
        db.upsert_cached_message("a3", "inbox", Some("harbour lights"), None, None, Some("2026-01-03"), 0, None, None)
            .unwrap();
        db.with_conn(|conn| {
            conn.execute_batch(
                "DROP TRIGGER message_cache_ai;
                 DROP TRIGGER message_cache_ad;
                 DROP TRIGGER message_cache_au;
                 DELETE FROM message_fts;
                 INSERT INTO message_fts(rowid, aster_id, subject, sender, recipients, body_text)
                 SELECT rowid + 100, aster_id, COALESCE(subject,''), COALESCE(sender,''),
                        COALESCE(recipients,''), COALESCE(body_text,'')
                 FROM message_cache;
                 CREATE TRIGGER message_cache_ai AFTER INSERT ON message_cache BEGIN
                     INSERT INTO message_fts(aster_id, subject, sender, recipients, body_text)
                     VALUES (NEW.aster_id, COALESCE(NEW.subject,''), COALESCE(NEW.sender,''),
                             COALESCE(NEW.recipients,''), COALESCE(NEW.body_text,''));
                 END;
                 CREATE TRIGGER message_cache_ad AFTER DELETE ON message_cache BEGIN
                     DELETE FROM message_fts WHERE aster_id = OLD.aster_id;
                 END;
                 CREATE TRIGGER message_cache_au AFTER UPDATE ON message_cache BEGIN
                     DELETE FROM message_fts WHERE aster_id = OLD.aster_id;
                     INSERT INTO message_fts(aster_id, subject, sender, recipients, body_text)
                     VALUES (NEW.aster_id, COALESCE(NEW.subject,''), COALESCE(NEW.sender,''),
                             COALESCE(NEW.recipients,''), COALESCE(NEW.body_text,''));
                 END;",
            )
        })
        .unwrap();
        assert!(!fts_rowids_match_cache(&db));
        drop(db);

        let db = Database::open_with_key(dir.path(), &key).unwrap();
        assert!(fts_rowids_match_cache(&db));
        let au: String = db
            .with_conn(|conn| {
                conn.query_row(
                    "SELECT sql FROM sqlite_master WHERE type = 'trigger' AND name = 'message_cache_au'",
                    [],
                    |r| r.get(0),
                )
            })
            .unwrap();
        assert!(au.contains("UPDATE OF"));
        assert_eq!(db.fts_search("harbour", 10).unwrap(), vec!["a3".to_string()]);

        mark_fts_row(&db, "a1");
        db.set_message_flags_by_id("a1", 1).unwrap();
        assert_eq!(fts_subject(&db, "a1").as_deref(), Some("untouched"));
        db.delete_message_by_aster_id("a3").unwrap();
        assert!(db.fts_search("harbour", 10).unwrap().is_empty());
        insert(&db, "a4", "inbox");
        assert!(fts_rowids_match_cache(&db));
        drop(db);

        let db = Database::open_with_key(dir.path(), &key).unwrap();
        assert_eq!(fts_subject(&db, "a1").as_deref(), Some("untouched"), "a migrated index is not rebuilt again");
    }

    #[test]
    fn get_cached_messages_batches_and_skips_body() {
        let (_d, db) = open_db();
        for i in 0..1200 {
            if i % 3 == 0 {
                insert(&db, &format!("m{}", i), "inbox");
            }
        }
        let att = |seq: i64| CachedAttachment {
            seq,
            name: format!("f{}.txt", seq),
            content_type: "text/plain".to_string(),
            content_id: None,
            is_inline: false,
            size: 3,
            data: b"abc".to_vec(),
        };
        db.replace_message_attachments("m3", &[att(1), att(0)]).unwrap();
        db.replace_message_attachments("m1197", &[att(0)]).unwrap();

        let mut ids: Vec<String> = (0..1200).map(|i| format!("m{}", i)).collect();
        ids.push("m0".to_string());
        let with_body = db.get_cached_messages(&ids, true).unwrap();
        assert_eq!(with_body.len(), 400);
        let one = db.get_cached_message("m999").unwrap().unwrap();
        let batched = &with_body["m999"];
        assert_eq!(batched.body_text, one.body_text);
        assert_eq!(batched.raw_headers, one.raw_headers);
        assert_eq!(batched.subject, one.subject);

        let meta_only = db.get_cached_messages(&ids, false).unwrap();
        assert_eq!(meta_only.len(), 400);
        assert!(meta_only.values().all(|m| m.body_text.is_none()));
        assert_eq!(meta_only["m999"].subject, one.subject);

        let atts = db.get_attachment_meta_for_messages(&ids).unwrap();
        assert_eq!(atts.len(), 2);
        let seqs: Vec<i64> = atts["m3"].iter().map(|a| a.seq).collect();
        assert_eq!(seqs, vec![0, 1]);
        assert!(atts["m3"].iter().all(|a| a.data.is_empty()));
        assert_eq!(atts["m1197"].len(), 1);
        assert!(db.get_cached_messages(&[], true).unwrap().is_empty());
    }

    #[test]
    fn db_stats_counts() {
        let (_d, db) = open_db();
        insert(&db, "a1", "inbox");
        db.set_sync_state("last_sync_ts", "1234").unwrap();
        let (messages, passwords, last_sync) = db.db_stats().unwrap();
        assert_eq!(messages, 1);
        assert_eq!(passwords, 0);
        assert_eq!(last_sync.as_deref(), Some("1234"));
    }

    #[test]
    fn message_keywords_roundtrip_and_survive_sync_updates() {
        let dir = tempfile::tempdir().unwrap();
        let db = Database::open_with_key(dir.path(), &[7u8; 32]).unwrap();
        db.upsert_cached_message("kw-a", "inbox", Some("s"), None, None, None, 1, None, None).unwrap();
        db.upsert_cached_message("kw-b", "archive", Some("s"), None, None, None, 1, None, None).unwrap();
        db.set_message_keywords("kw-a", &["Work".to_string(), "$label1".to_string(), "WORK".to_string()])
            .unwrap();
        db.set_message_keywords("kw-b", &["$label2".to_string()]).unwrap();
        assert_eq!(db.message_keywords("kw-a").unwrap(), vec!["$label1", "Work"]);

        // A sync refresh of the message leaves them in place.
        db.upsert_cached_message("kw-a", "inbox", Some("s2"), None, None, None, 2, None, None).unwrap();
        let inbox = db.folder_keywords("inbox").unwrap();
        assert_eq!(inbox.get("kw-a").unwrap(), &vec!["$label1".to_string(), "Work".to_string()]);
        assert!(!inbox.contains_key("kw-b"));

        db.set_message_keywords("kw-a", &[]).unwrap();
        assert!(db.message_keywords("kw-a").unwrap().is_empty());

        db.clear_all_user_data().unwrap();
        assert!(db.message_keywords("kw-b").unwrap().is_empty());
    }

    fn custom_tag(token: &str, name: &str, keyword: Option<&str>) -> CustomTag {
        CustomTag {
            tag_token: token.to_string(),
            server_id: format!("id-{}", token),
            name: name.to_string(),
            keyword: keyword.map(str::to_string),
            position: 0,
        }
    }

    #[test]
    fn tag_keywords_join_the_stored_keywords_of_a_message() {
        let (_d, db) = open_db();
        insert(&db, "t-a", "inbox");
        insert(&db, "t-b", "inbox");
        db.set_message_keywords("t-a", &["$label1".to_string()]).unwrap();
        assert!(db
            .replace_custom_tags(&[
                custom_tag("tok-work", "Work", Some("Work")),
                custom_tag("tok-hidden", "work", None),
            ])
            .unwrap());
        assert!(!db
            .replace_custom_tags(&[
                custom_tag("tok-hidden", "work", None),
                custom_tag("tok-work", "Work", Some("Work")),
            ])
            .unwrap());

        let ids = vec!["t-a".to_string(), "t-b".to_string()];
        db.add_message_tag(&ids, "tok-work").unwrap();
        db.add_message_tag(&ids[..1], "tok-hidden").unwrap();
        assert_eq!(db.message_keywords("t-a").unwrap(), vec!["$label1", "Work"]);
        assert_eq!(db.message_keywords("t-b").unwrap(), vec!["Work"]);
        let inbox = db.folder_keywords("inbox").unwrap();
        assert_eq!(
            inbox.get("t-a").unwrap(),
            &vec!["$label1".to_string(), "$label2".to_string(), "Work".to_string()]
        );
        assert_eq!(
            db.message_tags(&ids).unwrap().get("t-a").unwrap(),
            &vec!["tok-hidden".to_string(), "tok-work".to_string()]
        );

        db.set_message_keywords("t-b", &["work".to_string(), "Later".to_string()]).unwrap();
        assert_eq!(db.message_keywords("t-b").unwrap(), vec!["Later", "Work"]);

        db.remove_message_tag(&ids[1..], "tok-work").unwrap();
        assert_eq!(db.message_keywords("t-b").unwrap(), vec!["Later"]);
        assert!(db.set_message_tags("t-b", &["tok-work".to_string()]).unwrap());
        assert!(!db.set_message_tags("t-b", &["tok-work".to_string()]).unwrap());

        let mut affected = db.delete_custom_tag("tok-work").unwrap();
        affected.sort();
        assert_eq!(affected, ids);
        assert_eq!(db.message_keywords("t-a").unwrap(), vec!["$label1"]);
        assert_eq!(db.list_custom_tags().unwrap().len(), 1);

        db.clear_all_user_data().unwrap();
        assert!(db.list_custom_tags().unwrap().is_empty());
        assert!(db.message_tags(&ids).unwrap().is_empty());
    }

    #[test]
    fn upserting_a_tag_touches_one_row_and_never_duplicates_a_keyword() {
        let (_d, db) = open_db();
        insert(&db, "t-u", "inbox");
        db.replace_custom_tags(&[custom_tag("tok-a", "A", Some("A")), custom_tag("tok-b", "B", Some("B"))])
            .unwrap();
        let ids = vec!["t-u".to_string()];
        db.add_message_tag(&ids, "tok-a").unwrap();

        db.upsert_custom_tag(&custom_tag("tok-c", "C", Some("C"))).unwrap();
        db.upsert_custom_tag(&custom_tag("tok-c", "C", Some("C"))).unwrap();
        let tags = db.list_custom_tags().unwrap();
        assert_eq!(tags.len(), 3);
        assert_eq!(tags[0], custom_tag("tok-a", "A", Some("A")));
        assert_eq!(tags[1], custom_tag("tok-b", "B", Some("B")));
        assert_eq!(tags[2], custom_tag("tok-c", "C", Some("C")));
        assert_eq!(db.messages_with_tag("tok-a").unwrap(), ids);

        db.upsert_custom_tag(&custom_tag("tok-d", "a", Some("a"))).unwrap();
        let tags = db.list_custom_tags().unwrap();
        assert_eq!(tags.len(), 4);
        assert_eq!(tags[3], custom_tag("tok-d", "a", None));
        assert_eq!(tags[0].keyword.as_deref(), Some("A"));

        db.upsert_custom_tag(&custom_tag("tok-c", "C2", Some("C2"))).unwrap();
        let tags = db.list_custom_tags().unwrap();
        assert_eq!(tags.len(), 4);
        assert_eq!(tags[2], custom_tag("tok-c", "C2", Some("C2")));
    }

    #[test]
    fn replacing_tags_drops_assignments_of_removed_tags() {
        let (_d, db) = open_db();
        insert(&db, "t-c", "inbox");
        db.replace_custom_tags(&[custom_tag("tok-a", "A", Some("A")), custom_tag("tok-b", "B", Some("B"))])
            .unwrap();
        let ids = vec!["t-c".to_string()];
        db.add_message_tag(&ids, "tok-a").unwrap();
        db.add_message_tag(&ids, "tok-b").unwrap();
        assert_eq!(db.messages_with_tag("tok-a").unwrap(), ids);
        db.replace_custom_tags(&[custom_tag("tok-b", "B2", Some("B2"))]).unwrap();
        assert_eq!(db.message_keywords("t-c").unwrap(), vec!["B2"]);
        assert!(db.messages_with_tag("tok-a").unwrap().is_empty());
    }

    fn named_tag(token: &str, name: &str) -> CustomTag {
        custom_tag(token, name, crate::tags::keyword_for_name(name).as_deref())
    }

    #[test]
    fn imap_keywords_carry_the_client_forms_of_a_label() {
        let (dir, db) = open_db();
        insert(&db, "t-x", "inbox");
        insert(&db, "t-y", "inbox");
        db.replace_custom_tags(&[named_tag("tok-fun", "\u{1F37F} Entretenimento")]).unwrap();
        let own = crate::tags::keyword_for_name("\u{1F37F} Entretenimento").unwrap();
        let legacy = "&2dzffw-_entretenimento".to_string();
        let readable = "=f0=9f=8d=bf=20entretenimento".to_string();

        db.set_message_keywords("t-x", &[legacy.to_uppercase(), readable.clone(), "$label1".to_string()])
            .unwrap();
        assert_eq!(db.message_keywords("t-x").unwrap(), vec!["$label1"]);

        let ids = vec!["t-y".to_string()];
        db.add_message_tag(&ids, "tok-fun").unwrap();
        let mut expected = vec![own.clone(), legacy.clone(), readable.clone()];
        expected.sort();
        assert_eq!(db.message_keywords("t-y").unwrap(), vec![own.clone()]);
        let mut fetched = db.folder_keywords("inbox").unwrap().remove("t-y").unwrap();
        fetched.sort();
        assert_eq!(fetched, expected);
        let mut fetched = db.keywords_for_messages(&ids).unwrap().remove("t-y").unwrap();
        fetched.sort();
        assert_eq!(fetched, expected);

        db.with_conn(|conn| conn.execute("DELETE FROM custom_tag_alias", [])).unwrap();
        assert_eq!(db.folder_keywords("inbox").unwrap().remove("t-y").unwrap(), vec![own.clone()]);
        drop(db);
        let db = Database::open_with_key(dir.path(), &[7u8; 32]).unwrap();
        let mut fetched = db.folder_keywords("inbox").unwrap().remove("t-y").unwrap();
        fetched.sort();
        assert_eq!(fetched, expected);

        db.delete_custom_tag("tok-fun").unwrap();
        db.upsert_custom_tag(&named_tag("tok-later", "Mais tarde")).unwrap();
        db.add_message_tag(&ids, "tok-later").unwrap();
        let mut fetched = db.folder_keywords("inbox").unwrap().remove("t-y").unwrap();
        fetched.sort();
        assert_eq!(fetched, vec!["$label5", "Mais&ACA-tarde", "mais=20tarde", "mais_tarde"]);
        let stale: i64 = db
            .with_conn(|conn| {
                conn.query_row(
                    "SELECT COUNT(*) FROM custom_tag_alias WHERE tag_token = 'tok-fun'",
                    [],
                    |r| r.get(0),
                )
            })
            .unwrap();
        assert_eq!(stale, 0);
    }

    #[test]
    fn a_stored_client_form_moves_onto_its_label() {
        let (_d, db) = open_db();
        insert(&db, "t-z", "inbox");
        db.set_message_keywords("t-z", &["mais_tarde".to_string(), "$label2".to_string()]).unwrap();
        db.replace_custom_tags(&[named_tag("tok-later", "Mais tarde")]).unwrap();
        db.add_message_tag(&["t-z".to_string()], "tok-later").unwrap();
        assert_eq!(db.message_keywords("t-z").unwrap(), vec!["$label2", "Mais&ACA-tarde"]);

        db.set_message_keywords("t-z", &["MAIS=20TARDE".to_string(), "$label2".to_string()]).unwrap();
        assert_eq!(db.message_keywords("t-z").unwrap(), vec!["$label2", "Mais&ACA-tarde"]);
    }

    #[test]
    fn message_copy_format_is_account_scoped_and_survives_cache_repair() {
        let (_dir, db) = open_db();
        let digest = [8; 32];
        db.remember_bound_copy("one", &digest).unwrap();
        db.remember_bound_copy("one", &digest).unwrap();
        db.repair_cache().unwrap();
        assert!(db.has_bound_copy("one", &digest).unwrap());
        assert!(!db.has_bound_copy("two", &digest).unwrap());
        assert!(!db.has_bound_copy("one", &[9; 32]).unwrap());
        db.forget_openings().unwrap();
        assert!(!db.has_bound_copy("one", &digest).unwrap());
    }

    #[test]
    fn repair_cache_wipes_messages() {
        let (_d, db) = open_db();
        insert(&db, "a1", "inbox");
        db.assign_uid_if_missing("inbox", "a1").unwrap();
        db.set_sync_state("k", "v").unwrap();
        db.repair_cache().unwrap();
        assert_eq!(db.count_cached_messages("inbox").unwrap(), 0);
        assert_eq!(db.max_uid("inbox").unwrap(), 0);
        assert!(db.get_sync_state("k").unwrap().is_none());
    }

    #[test]
    fn repair_cache_moves_every_state_forward() {
        let (_d, db) = open_db();
        for _ in 0..3 {
            let state = db.jmap_state_bump("Email").unwrap();
            db.jmap_change_log_append("Email", state, "a1", "updated").unwrap();
        }
        for _ in 0..2 {
            let before: Vec<i64> = JMAP_STATE_TYPES.iter().map(|ty| db.jmap_state_get(ty).unwrap()).collect();
            db.repair_cache().unwrap();
            for (ty, old) in JMAP_STATE_TYPES.iter().zip(before) {
                let now = db.jmap_state_get(ty).unwrap();
                assert!(now > old, "{ty}");
                assert!(db.jmap_changes_since(ty, old).unwrap().2, "{ty}");
                assert!(db.jmap_changes_since_limited(ty, old, 10).unwrap().2, "{ty}");
                assert_eq!(db.jmap_changes_since(ty, now).unwrap(), (Vec::new(), now, false, false));
            }
        }
        let repaired = db.jmap_state_get("Email").unwrap();
        let state = db.jmap_state_bump("Email").unwrap();
        db.jmap_change_log_append("Email", state, "a2", "created").unwrap();
        let (entries, _, too_old, _) = db.jmap_changes_since("Email", repaired).unwrap();
        assert!(!too_old);
        assert_eq!(entries, vec![("a2".to_string(), "created".to_string())]);
        assert!(db.jmap_changes_since("Email", repaired - 1).unwrap().2);
    }

    #[test]
    fn submissions_are_read_by_id_and_pruned_to_the_newest() {
        let (_d, db) = open_db();
        for (id, undo_status) in [("s1", "pending"), ("s2", "final"), ("s3", "final"), ("s4", "final")] {
            db.jmap_submission_put(&JmapSubmissionRow {
                id: id.to_string(),
                email_id: format!("e-{}", id),
                thread_id: "t".to_string(),
                identity_id: "i".to_string(),
                envelope: "{}".to_string(),
                send_at: "2026-01-01T00:00:00Z".to_string(),
                undo_status: undo_status.to_string(),
            })
            .unwrap();
        }
        assert_eq!(db.jmap_submission_get("s3").unwrap().unwrap().email_id, "e-s3");
        assert!(db.jmap_submission_get("s9").unwrap().is_none());
        assert!(db.jmap_submission_prune(4).unwrap().is_empty());
        assert_eq!(db.jmap_submission_prune(2).unwrap(), vec!["s2".to_string()]);
        let left: Vec<String> = db.jmap_submission_list().unwrap().into_iter().map(|row| row.id).collect();
        assert_eq!(left, ["s1", "s3", "s4"]);
    }

    fn owner(aster_id: &str, unrecorded: bool) -> OpeningOwner {
        OpeningOwner { aster_id: aster_id.to_string(), unrecorded }
    }

    fn lookup(owner: Option<OpeningOwner>, unknown_history: bool) -> OpeningLookup {
        OpeningLookup { owner, unknown_history }
    }

    #[test]
    fn recovery_copy_history_is_scoped_to_the_account_and_survives_cache_repair() {
        let (_d, db) = open_db();
        let key = [8; 32];
        assert!(db.claim_recovery_copy("one", &key, "a").unwrap());
        assert!(db.claim_recovery_copy("two", &key, "b").unwrap());
        db.repair_cache().unwrap();
        assert!(!db.claim_recovery_copy("one", &key, "b").unwrap());
        assert!(db.claim_recovery_copy("one", &key, "a").unwrap());
        db.forget_openings().unwrap();
        assert!(db.claim_recovery_copy("one", &key, "b").unwrap());
    }

    #[test]
    fn recovery_copy_history_keeps_the_latest_entries_per_account() {
        let (_d, db) = open_db();
        let first = [3; 32];
        assert!(db.claim_recovery_copy("one", &first, "a").unwrap());
        assert!(db.claim_recovery_copy("two", &first, "b").unwrap());
        db.with_conn(|conn| {
            conn.execute_batch(
                "WITH RECURSIVE entries(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM entries WHERE i < 4095) \
                 INSERT INTO opened_recovery_copy (account_id, record_key, aster_id) \
                 SELECT 'one', CAST(i AS BLOB), 'item' FROM entries;",
            )
        })
        .unwrap();
        assert!(db.claim_recovery_copy("one", &[4; 32], "last").unwrap());
        assert!(!db.claim_recovery_copy("one", &[4; 32], "other").unwrap());
        assert!(!db.claim_recovery_copy("two", &first, "other").unwrap());
        assert!(db.claim_recovery_copy("one", &first, "other").unwrap());
    }

    #[test]
    fn an_opening_is_claimed_by_its_first_item_for_good() {
        let (_d, db) = open_db();
        db.settle_openings("acct").unwrap();
        assert_eq!(db.opening_owner("acct", "k", "a").unwrap(), lookup(None, false));
        assert_eq!(db.claim_opening("acct", "k", "a", false).unwrap(), owner("a", false));
        assert_eq!(db.claim_opening("acct", "k", "b", true).unwrap(), owner("a", false));
        db.repair_cache().unwrap();
        assert_eq!(db.opening_owner("acct", "k", "b").unwrap(), lookup(Some(owner("a", false)), false));
        assert_eq!(db.claim_opening("acct", "other", "b", true).unwrap(), owner("b", false));
    }

    #[test]
    fn openings_outlive_sign_out_and_stay_with_their_account() {
        let (dir, db) = open_db();
        db.settle_openings("acct").unwrap();
        db.claim_opening("acct", "k", "a", false).unwrap();
        db.clear_all_user_data().unwrap();
        let rt = tokio::runtime::Builder::new_current_thread().build().unwrap();
        rt.block_on(db.clear_user_data_or_defer(dir.path())).unwrap();
        assert_eq!(db.opening_owner("acct", "k", "a").unwrap(), lookup(Some(owner("a", false)), false));
        assert_eq!(db.opening_owner("other-acct", "k", "b").unwrap(), lookup(None, true));
        assert_eq!(db.claim_opening("other-acct", "k", "b", false).unwrap(), owner("b", true));
    }

    #[test]
    fn an_unsettled_account_marks_new_openings_unrecorded() {
        let (_d, db) = open_db();
        assert_eq!(db.opening_owner("acct", "k", "a").unwrap(), lookup(None, true));
        assert_eq!(db.claim_opening("acct", "k", "a", false).unwrap(), owner("a", true));
        assert_eq!(db.claim_opening("acct", "vouched", "b", true).unwrap(), owner("b", false));
        db.settle_openings("acct").unwrap();
        assert_eq!(db.claim_opening("acct", "later", "c", false).unwrap(), owner("c", false));
        assert_eq!(db.opening_owner("acct", "k", "a").unwrap(), lookup(Some(owner("a", true)), false));
    }

    #[test]
    fn removing_the_account_forgets_its_openings_and_settling() {
        let (_d, db) = open_db();
        db.settle_openings("acct").unwrap();
        db.claim_opening("acct", "k", "a", false).unwrap();
        db.forget_openings().unwrap();
        assert_eq!(db.opening_owner("acct", "k", "b").unwrap(), lookup(None, true));
        assert_eq!(db.claim_opening("acct", "k", "b", false).unwrap(), owner("b", true));
    }

    #[test]
    fn a_replaced_cache_file_forgets_settling() {
        let dir = tempfile::tempdir().unwrap();
        {
            let db = Database::open_with_key(dir.path(), &[7u8; 32]).unwrap();
            db.settle_openings("acct").unwrap();
            db.claim_opening("acct", "k", "a", false).unwrap();
        }
        destroy_cache_files(dir.path()).unwrap();
        let db = Database::open_with_key(dir.path(), &[7u8; 32]).unwrap();
        assert_eq!(db.opening_owner("acct", "k", "b").unwrap(), lookup(None, true));
        assert_eq!(db.claim_opening("acct", "k", "b", false).unwrap(), owner("b", true));
    }

    #[test]
    fn openings_past_the_cap_are_evicted_but_still_known() {
        let (_d, db) = open_db();
        db.settle_openings("acct").unwrap();
        db.claim_opening("acct", "k1", "a1", false).unwrap();
        db.claim_opening("acct", "k2", "a2", true).unwrap();
        db.with_conn(|conn| {
            conn.execute("UPDATE opened_bootstrap SET first_seen = 1 WHERE record_key IN ('k1', 'k2')", [])
                .map(|_| ())
        })
        .unwrap();
        db.claim_opening("acct", "k3", "a3", false).unwrap();
        db.claim_opening("acct", "k4", "a4", false).unwrap();
        assert_eq!(db.prune_openings("acct", 2).unwrap(), 2);
        assert_eq!(db.prune_openings("acct", 2).unwrap(), 0);
        let count: i64 = db
            .with_conn(|conn| conn.query_row("SELECT COUNT(*) FROM opened_bootstrap", [], |r| r.get(0)))
            .unwrap();
        assert_eq!(count, 2);
        let filter_bytes: i64 = db
            .with_conn(|conn| conn.query_row("SELECT SUM(LENGTH(bits)) FROM opening_record_evicted", [], |r| r.get(0)))
            .unwrap();
        assert_eq!(filter_bytes, EVICTED_FILTER_BYTES as i64);
        assert_eq!(db.opening_owner("acct", "k1", "a1").unwrap(), lookup(None, false));
        assert_eq!(db.opening_owner("acct", "k1", "other").unwrap(), lookup(None, true));
        assert_eq!(db.claim_opening("acct", "k1", "other", false).unwrap(), owner("other", true));
        assert_eq!(db.claim_opening("acct", "k2", "a2", false).unwrap(), owner("a2", false));
        assert_eq!(db.claim_opening("acct", "k5", "a5", false).unwrap(), owner("a5", false));
    }

    fn evict_two_openings(db: &Database) {
        db.settle_openings("acct").unwrap();
        db.claim_opening("acct", "k1", "a1", false).unwrap();
        db.with_conn(|conn| {
            conn.execute("UPDATE opened_bootstrap SET first_seen = 1 WHERE record_key = 'k1'", []).map(|_| ())
        })
        .unwrap();
        db.claim_opening("acct", "k2", "a2", false).unwrap();
        assert_eq!(db.prune_openings("acct", 1).unwrap(), 1);
        assert_eq!(db.opening_owner("acct", "k1", "a1").unwrap(), lookup(None, false));
    }

    #[test]
    fn the_evicted_filter_is_keyed_by_a_device_secret() {
        use sha2::Digest;

        let (_d, db) = open_db();
        evict_two_openings(&db);
        let (bits, secret): (Vec<u8>, Vec<u8>) = db
            .with_conn(|conn| {
                conn.query_row(
                    "SELECT e.bits, k.secret FROM opening_record_evicted e \
                     JOIN opening_record_filter_key k ON k.account_id = e.account_id",
                    [],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
            })
            .unwrap();
        assert_eq!(secret.len(), EVICTED_FILTER_KEY_LEN);
        assert!(secret.iter().any(|byte| *byte != 0));
        let digest = sha2::Sha256::digest(b"k1");
        let mut unkeyed = digest
            .as_chunks::<4>()
            .0
            .iter()
            .map(|chunk| u32::from_be_bytes(*chunk) as usize % EVICTED_FILTER_BITS);
        assert!(
            !unkeyed.all(|bit| bits[bit / 8] & (1 << (bit % 8)) != 0),
            "the filter positions can be computed without the device secret"
        );
    }

    #[test]
    fn a_lost_filter_secret_keeps_evicted_openings_unknown() {
        let (_d, db) = open_db();
        evict_two_openings(&db);
        db.with_conn(|conn| conn.execute("DELETE FROM opening_record_filter_key", []).map(|_| ())).unwrap();
        assert_eq!(db.opening_owner("acct", "k1", "a1").unwrap(), lookup(None, true));
        assert_eq!(db.opening_owner("acct", "k9", "a9").unwrap(), lookup(None, true));
        db.claim_opening("acct", "k3", "a3", false).unwrap();
        db.prune_openings("acct", 1).unwrap();
        assert_eq!(db.opening_owner("acct", "k1", "a1").unwrap(), lookup(None, true));
    }

    #[test]
    fn a_damaged_evicted_filter_keeps_evicted_openings_unknown() {
        let (_d, db) = open_db();
        evict_two_openings(&db);
        db.with_conn(|conn| conn.execute("UPDATE opening_record_evicted SET bits = x'00'", []).map(|_| ()))
            .unwrap();
        assert_eq!(db.opening_owner("acct", "k1", "a1").unwrap(), lookup(None, true));
        db.claim_opening("acct", "k3", "a3", false).unwrap();
        db.prune_openings("acct", 1).unwrap();
        assert_eq!(db.opening_owner("acct", "k1", "a1").unwrap(), lookup(None, true));
    }

    #[test]
    fn a_saturated_evicted_filter_never_vouches_for_a_pair() {
        let (_d, db) = open_db();
        evict_two_openings(&db);
        db.with_conn(|conn| {
            conn.execute("UPDATE opening_record_evicted SET bits = ?1", [vec![0xffu8; EVICTED_FILTER_BYTES]])
                .map(|_| ())
        })
        .unwrap();
        assert_eq!(db.opening_owner("acct", "k1", "a1").unwrap(), lookup(None, true));
        assert_eq!(db.opening_owner("acct", "k8", "a8").unwrap(), lookup(None, true));
        assert_eq!(db.claim_opening("acct", "k8", "a8", false).unwrap(), owner("a8", true));
    }

    #[test]
    fn an_older_opening_table_is_rebuilt() {
        let dir = tempfile::tempdir().unwrap();
        {
            let db = Database::open_with_key(dir.path(), &[7u8; 32]).unwrap();
            db.with_conn(|conn| {
                conn.execute_batch(
                    "DROP TABLE opened_bootstrap;
                     CREATE TABLE opened_bootstrap (record_key TEXT PRIMARY KEY, aster_id TEXT NOT NULL, first_seen INTEGER NOT NULL);
                     INSERT INTO opened_bootstrap VALUES ('k', 'a', 1);",
                )
            })
            .unwrap();
        }
        let db = Database::open_with_key(dir.path(), &[7u8; 32]).unwrap();
        db.settle_openings("acct").unwrap();
        assert_eq!(db.claim_opening("acct", "k", "b", false).unwrap(), owner("b", false));
    }

    #[test]
    fn account_bound_floors_outlive_a_cache_repair() {
        let (_d, db) = open_db();
        assert_eq!(db.earliest_account_bound_floor("pin").unwrap(), None);
        db.record_account_bound_floor("pin", "me@astermail.org", 200).unwrap();
        db.repair_cache().unwrap();
        assert_eq!(db.earliest_account_bound_floor("pin").unwrap(), Some(200));
        assert_eq!(db.earliest_account_bound_floor("other").unwrap(), None);
    }

    #[test]
    fn the_earliest_account_bound_floor_spans_every_address() {
        let (_d, db) = open_db();
        db.record_account_bound_floor("pin", "alias@astermail.org", 500).unwrap();
        assert_eq!(db.earliest_account_bound_floor("pin").unwrap(), Some(500));
        db.record_account_bound_floor("pin", "me@astermail.org", 200).unwrap();
        assert_eq!(db.earliest_account_bound_floor("pin").unwrap(), Some(200));
        db.record_account_bound_floor("pin", "old@astermail.org", 0).unwrap();
        assert_eq!(db.earliest_account_bound_floor("pin").unwrap(), Some(200));
    }

    #[test]
    fn an_account_bound_floor_only_moves_earlier() {
        let (_d, db) = open_db();
        db.record_account_bound_floor("pin", "me@astermail.org", 200).unwrap();
        db.record_account_bound_floor("pin", "me@astermail.org", 900).unwrap();
        assert_eq!(db.earliest_account_bound_floor("pin").unwrap(), Some(200));
        db.record_account_bound_floor("pin", "me@astermail.org", 100).unwrap();
        assert_eq!(db.earliest_account_bound_floor("pin").unwrap(), Some(100));
    }

    #[test]
    fn unbound_openings_are_kept_newest_first_until_forgotten() {
        let (_d, db) = open_db();
        for (id, at) in [("a", 100), ("b", 300), ("c", 200)] {
            db.note_account_unbound_opening("pin", "me@astermail.org", id, at, 2).unwrap();
        }
        db.note_account_unbound_opening("other", "me@astermail.org", "d", 900, 2).unwrap();
        let mut after = db.account_unbound_openings_after("pin", "me@astermail.org", 100).unwrap();
        after.sort();
        assert_eq!(after, vec!["b".to_string(), "c".to_string()]);
        assert_eq!(db.account_unbound_openings_after("pin", "me@astermail.org", 250).unwrap(), vec!["b".to_string()]);
        db.forget_account_unbound_opening("pin", "me@astermail.org", "b").unwrap();
        assert_eq!(db.account_unbound_openings_after("pin", "me@astermail.org", 0).unwrap(), vec!["c".to_string()]);
        assert_eq!(db.account_unbound_openings_after("other", "me@astermail.org", 0).unwrap(), vec!["d".to_string()]);
    }

    #[test]
    fn account_bound_floors_are_wiped_with_user_data() {
        let (_d, db) = open_db();
        db.record_account_bound_floor("pin", "me@astermail.org", 200).unwrap();
        db.clear_all_user_data().unwrap();
        assert_eq!(db.earliest_account_bound_floor("pin").unwrap(), None);
    }

    #[test]
    fn recipient_pins_are_updated_in_place_and_outlive_a_cache_repair() {
        use crate::crypto::recipient_trust::RecipientPin;

        let (_d, db) = open_db();
        assert!(db.recipient_pin_get("pin").unwrap().is_none());

        let first = RecipientPin {
            identity_fingerprint: "aa".to_string(),
            owner_fingerprint: "BB".to_string(),
            pq_seen: false,
            pq_fingerprint: String::new(),
            transcript_bound: false,
            binding_epoch: 0,
            binding_fingerprint: String::new(),
            hosted: false,
            flagged: false,
            address_rooted: false,
            signature_level: 0,
            x3dh_floor: 0,
            root_evidence: 0,
            unverified_notice: 0,
            first_account_key: "account".to_string(),
            owner_origin: 1,
            owner_saved_at: 1_780_000_000,
            opk_seen: false,
            opk_grace_at: 0,
            retired_fingerprints: Vec::new(),
            pending_identity: String::new(),
        };
        db.recipient_pin_put("pin", &first).unwrap();
        assert_eq!(db.recipient_pin_get("pin").unwrap(), Some(first.clone()));

        let rotated = RecipientPin {
            identity_fingerprint: "cc".to_string(),
            pq_seen: true,
            pq_fingerprint: "dd".to_string(),
            transcript_bound: true,
            binding_epoch: 9,
            binding_fingerprint: "ee".to_string(),
            hosted: true,
            flagged: true,
            address_rooted: true,
            signature_level: 3,
            x3dh_floor: 4,
            root_evidence: 2,
            unverified_notice: 1,
            opk_seen: true,
            opk_grace_at: 1_790_000_000,
            retired_fingerprints: vec!["ff".to_string(), "aa".to_string()],
            pending_identity: "11".to_string(),
            ..first
        };
        db.recipient_pin_put("pin", &rotated).unwrap();
        db.repair_cache().unwrap();
        db.clear_user_data().unwrap();
        assert_eq!(db.recipient_pin_get("pin").unwrap(), Some(rotated));
    }

    #[test]
    fn a_sender_key_check_is_claimed_once_and_the_oldest_claims_are_removed() {
        let (_d, db) = open_db();
        assert!(db.claim_sender_key_check("me", "a1").unwrap());
        assert!(!db.claim_sender_key_check("me", "a1").unwrap());
        assert!(db.claim_sender_key_check("other", "a1").unwrap());
        db.with_conn(|conn| {
            conn.execute(
                "INSERT INTO sender_key_check (check_order, account_id, aster_id) VALUES (?1, 'me', 'late')",
                [SENDER_KEY_CHECKS_KEPT],
            )
        })
        .unwrap();
        assert!(db.claim_sender_key_check("me", "a2").unwrap());
        assert!(!db.claim_sender_key_check("other", "a1").unwrap());
        assert!(!db.claim_sender_key_check("me", "late").unwrap());
        let kept: i64 = db.with_conn(|conn| conn.query_row("SELECT COUNT(*) FROM sender_key_check", [], |r| r.get(0))).unwrap();
        assert_eq!(kept, 3);
    }

    #[test]
    fn an_older_pin_takes_its_last_change_as_the_time_its_account_key_was_saved() {
        let (dir, db) = open_db();
        db.with_conn(|conn| {
            conn.execute_batch(
                "ALTER TABLE recipient_key_pin DROP COLUMN owner_origin;
                 ALTER TABLE recipient_key_pin DROP COLUMN owner_saved_at;
                 INSERT INTO recipient_key_pin (pin_id, identity_fingerprint, owner_fingerprint, updated_at) VALUES ('old', 'if', 'of', 77);",
            )
        })
        .unwrap();
        drop(db);
        for _ in 0..2 {
            let db = Database::open_with_key(dir.path(), &[7u8; 32]).unwrap();
            let pin = db.recipient_pin_get("old").unwrap().unwrap();
            assert_eq!((pin.owner_origin, pin.owner_saved_at), (0, 77));
            db.recipient_pin_put("old", &pin).unwrap();
        }
    }

    #[test]
    fn a_pin_saved_before_key_history_reads_with_no_replaced_keys() {
        let (_d, db) = open_db();
        db.with_conn(|conn| {
            conn.execute_batch(
                "INSERT INTO recipient_key_pin (pin_id, identity_fingerprint, owner_fingerprint, updated_at) VALUES ('old', 'if', 'of', 1);",
            )
        })
        .unwrap();
        let pin = db.recipient_pin_get("old").unwrap().unwrap();
        assert_eq!(pin.owner_fingerprint, "of");
        assert_eq!(pin.identity_fingerprint, "if");
        assert!(pin.retired_fingerprints.is_empty());
        assert!(pin.pending_identity.is_empty());
    }

    #[test]
    fn clear_user_data_wipes_passwords_and_outbox() {
        let (_d, db) = open_db();
        insert(&db, "a1", "inbox");
        db.outbox_insert(b"mime", "from@x", "to@x").unwrap();
        db.clear_user_data().unwrap();
        assert_eq!(db.count_cached_messages("inbox").unwrap(), 0);
        assert!(db.outbox_list_pending().unwrap().is_empty());
    }

    #[test]
    fn a_failed_clear_removes_nothing_and_leaves_a_marker() {
        let (dir, db) = open_db();
        insert(&db, "a1", "inbox");
        db.with_conn(|conn| conn.execute_batch("ALTER TABLE outbox RENAME TO outbox_aside;"))
            .unwrap();

        let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap();
        let outcome = rt.block_on(db.clear_user_data_or_defer(dir.path()));

        assert!(outcome.is_err());
        assert!(Database::clear_pending(dir.path()));
        assert_eq!(db.count_cached_messages("inbox").unwrap(), 1);
        assert!(db.finish_pending_clear(dir.path(), false).is_err());
        assert!(Database::clear_pending(dir.path()));

        db.with_conn(|conn| conn.execute_batch("ALTER TABLE outbox_aside RENAME TO outbox;"))
            .unwrap();
        assert_eq!(db.finish_pending_clear(dir.path(), false), Ok(true));
        assert!(!Database::clear_pending(dir.path()));
        assert_eq!(db.count_cached_messages("inbox").unwrap(), 0);
        assert_eq!(db.finish_pending_clear(dir.path(), false), Ok(false));
    }

    #[test]
    fn a_pending_clear_keeps_the_data_of_a_linked_account() {
        let (dir, db) = open_db();
        std::fs::write(dir.path().join(PENDING_CLEAR_MARKER), b"").unwrap();
        insert(&db, "a1", "inbox");

        assert_eq!(db.finish_pending_clear(dir.path(), true), Ok(false));
        assert_eq!(db.count_cached_messages("inbox").unwrap(), 1);
        assert!(!Database::clear_pending(dir.path()));

        assert_eq!(db.finish_pending_clear(dir.path(), false), Ok(false));
        assert_eq!(db.count_cached_messages("inbox").unwrap(), 1);
    }

    #[test]
    fn a_successful_clear_leaves_no_marker() {
        let (dir, db) = open_db();
        insert(&db, "a1", "inbox");
        let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap();
        rt.block_on(db.clear_user_data_or_defer(dir.path())).unwrap();
        assert!(!Database::clear_pending(dir.path()));
        assert_eq!(db.count_cached_messages("inbox").unwrap(), 0);
    }

    #[test]
    fn stored_size_counts_every_line_break_as_two_bytes() {
        let (_d, db) = open_db();
        let raw = "one\ntwo\r\nthree\rfour";
        db.upsert_cached_message("a1", "inbox", None, None, None, None, 0, Some(raw), None)
            .unwrap();
        db.upsert_cached_message("a2", "inbox", None, None, None, None, 0, None, None)
            .unwrap();
        db.update_cached_body("a2", raw, None).unwrap();
        let expected = "one\r\ntwo\r\nthree\r\nfour".len() as i64;
        for id in ["a1", "a2"] {
            let stored = db.get_cached_message(id).unwrap().unwrap();
            assert_eq!(stored.size, expected, "{}", id);
            assert_eq!(stored.body_text.as_deref(), Some(raw));
        }
        let meta = db.list_cached_message_meta("inbox").unwrap();
        let full = db.list_cached_messages("inbox").unwrap();
        for (m, f) in meta.iter().zip(full.iter()) {
            assert_eq!(
                crate::message_render::rendered_size(m, &[]),
                crate::message_render::render_text(f, &[]).len()
            );
        }
    }

    #[test]
    fn sizes_stored_before_line_break_normalizing_are_repaired_once() {
        let dir = tempfile::tempdir().unwrap();
        let bodies = ["one\ntwo\r\nthree\rfour", "plain", "\n\n", "caf\u{e9}\n\u{1f600}\r\n"];
        {
            let db = Database::open_with_key(dir.path(), &[7u8; 32]).unwrap();
            for (i, body) in bodies.iter().enumerate() {
                let id = format!("m{}", i);
                db.upsert_cached_message(&id, "inbox", None, None, None, None, 0, Some(body), None)
                    .unwrap();
            }
            db.upsert_cached_message("nobody", "inbox", None, None, None, None, 4321, None, None)
                .unwrap();
            db.with_conn(|conn| {
                conn.execute_batch(
                    "UPDATE message_cache SET size = length(CAST(body_text AS BLOB)) WHERE body_text IS NOT NULL;
                     PRAGMA user_version = 0;",
                )
            })
            .unwrap();
        }
        let db = Database::open_with_key(dir.path(), &[7u8; 32]).unwrap();
        for (i, body) in bodies.iter().enumerate() {
            let stored = db.get_cached_message(&format!("m{}", i)).unwrap().unwrap();
            assert_eq!(
                stored.size,
                crate::message_render::crlf_normalized_len(body) as i64,
                "body {}",
                i
            );
        }
        assert_eq!(db.get_cached_message("nobody").unwrap().unwrap().size, 4321);
        let revision: i64 = db
            .with_conn(|conn| conn.query_row("PRAGMA user_version", [], |r| r.get(0)))
            .unwrap();
        assert_eq!(revision, NOTE_RECHECK_REVISION);
    }

    #[test]
    fn reopening_keeps_signed_pins_verified_and_leaves_first_contact_pins_for_review() {
        use crate::crypto::recipient_trust::{
            needs_root_review, RecipientPin, ROOT_EVIDENCE_SIGNED_BUNDLE, ROOT_EVIDENCE_UNKNOWN,
        };
        let pin = |identity: &str, rooted: bool, epoch: i64| RecipientPin {
            identity_fingerprint: identity.to_string(),
            owner_fingerprint: "owner".to_string(),
            address_rooted: rooted,
            binding_epoch: epoch,
            ..Default::default()
        };
        let rows = [
            ("signed", pin("aa", false, 0), ROOT_EVIDENCE_SIGNED_BUNDLE),
            ("bound_rooted", pin("bb", true, 4), ROOT_EVIDENCE_SIGNED_BUNDLE),
            ("ambiguous_rooted", pin("cc", true, 0), ROOT_EVIDENCE_UNKNOWN),
            ("owner_only", pin("", false, 0), ROOT_EVIDENCE_UNKNOWN),
        ];
        for revision in [0, 1, 2] {
            let dir = tempfile::tempdir().unwrap();
            {
                let db = Database::open_with_key(dir.path(), &[7u8; 32]).unwrap();
                for (id, row, _) in &rows {
                    db.recipient_pin_put(id, row).unwrap();
                }
                db.with_conn(|conn| conn.execute_batch(&format!("PRAGMA user_version = {};", revision)))
                    .unwrap();
            }
            let db = Database::open_with_key(dir.path(), &[7u8; 32]).unwrap();
            for (id, row, evidence) in &rows {
                let stored = db.recipient_pin_get(id).unwrap().unwrap();
                assert_eq!(
                    stored,
                    RecipientPin {
                        root_evidence: *evidence,
                        ..row.clone()
                    },
                    "{id} at revision {revision}"
                );
            }
            assert!(db.recipient_pin_get("bound_rooted").unwrap().unwrap().address_rooted);
            assert!(needs_root_review(&db.recipient_pin_get("ambiguous_rooted").unwrap().unwrap()));

            let reopened = Database::open_with_key(dir.path(), &[7u8; 32]).unwrap();
            for (id, _, evidence) in &rows {
                assert_eq!(reopened.recipient_pin_get(id).unwrap().unwrap().root_evidence, *evidence);
            }
        }
    }

    #[test]
    fn the_not_verified_notice_lists_pending_pins_and_is_shown_once() {
        use crate::crypto::recipient_trust::{
            RecipientPin, UNVERIFIED_NOTICE_NONE, UNVERIFIED_NOTICE_PENDING, UNVERIFIED_NOTICE_SHOWN,
        };
        let (_d, db) = open_db();
        assert!(db.recipient_pin_unverified_notice_marks().unwrap().is_empty());
        for (id, notice) in [
            ("a", UNVERIFIED_NOTICE_PENDING),
            ("b", UNVERIFIED_NOTICE_PENDING),
            ("c", UNVERIFIED_NOTICE_NONE),
            ("d", UNVERIFIED_NOTICE_SHOWN),
        ] {
            db.recipient_pin_put(
                id,
                &RecipientPin {
                    identity_fingerprint: id.to_string(),
                    unverified_notice: notice,
                    ..Default::default()
                },
            )
            .unwrap();
        }
        let shown = db.recipient_pin_unverified_notice_marks().unwrap();
        assert_eq!(shown.len(), 2);
        db.recipient_pin_dismiss_unverified_notice(&shown).unwrap();
        assert!(db.recipient_pin_unverified_notice_marks().unwrap().is_empty());
        assert_eq!(db.recipient_pin_get("a").unwrap().unwrap().unverified_notice, UNVERIFIED_NOTICE_SHOWN);
        assert_eq!(db.recipient_pin_get("c").unwrap().unwrap().unverified_notice, UNVERIFIED_NOTICE_NONE);
    }

    fn pin_with_pending_notice(identity: &str) -> crate::crypto::recipient_trust::RecipientPin {
        crate::crypto::recipient_trust::RecipientPin {
            identity_fingerprint: identity.to_string(),
            owner_fingerprint: "owner".to_string(),
            pq_fingerprint: "pq".to_string(),
            unverified_notice: crate::crypto::recipient_trust::UNVERIFIED_NOTICE_PENDING,
            ..Default::default()
        }
    }

    #[test]
    fn dismissing_the_notice_keeps_an_address_added_after_it_was_shown() {
        use crate::crypto::recipient_trust::{UNVERIFIED_NOTICE_PENDING, UNVERIFIED_NOTICE_SHOWN};
        let (_d, db) = open_db();
        db.recipient_pin_put("a", &pin_with_pending_notice("first")).unwrap();
        let shown = db.recipient_pin_unverified_notice_marks().unwrap();
        db.recipient_pin_put("b", &pin_with_pending_notice("second")).unwrap();

        db.recipient_pin_dismiss_unverified_notice(&shown).unwrap();
        assert_eq!(db.recipient_pin_get("a").unwrap().unwrap().unverified_notice, UNVERIFIED_NOTICE_SHOWN);
        assert_eq!(db.recipient_pin_get("b").unwrap().unwrap().unverified_notice, UNVERIFIED_NOTICE_PENDING);

        let remaining = db.recipient_pin_unverified_notice_marks().unwrap();
        assert_eq!(remaining.len(), 1);
        db.recipient_pin_dismiss_unverified_notice(&[]).unwrap();
        assert_eq!(db.recipient_pin_unverified_notice_marks().unwrap(), remaining);
        db.recipient_pin_dismiss_unverified_notice(&remaining).unwrap();
        assert!(db.recipient_pin_unverified_notice_marks().unwrap().is_empty());
    }

    #[test]
    fn dismissing_the_notice_keeps_an_address_whose_key_changed_after_it_was_shown() {
        use crate::crypto::recipient_trust::{RecipientPin, UNVERIFIED_NOTICE_PENDING, UNVERIFIED_NOTICE_SHOWN};
        let first = pin_with_pending_notice("first");
        let changes = [
            RecipientPin { identity_fingerprint: "next".to_string(), ..first.clone() },
            RecipientPin { owner_fingerprint: "next".to_string(), ..first.clone() },
            RecipientPin { pq_fingerprint: "next".to_string(), ..first.clone() },
            RecipientPin { pending_identity: "next".to_string(), ..first.clone() },
        ];
        for changed in changes {
            let (_d, db) = open_db();
            db.recipient_pin_put("a", &first).unwrap();
            let shown = db.recipient_pin_unverified_notice_marks().unwrap();
            db.recipient_pin_put("a", &changed).unwrap();

            db.recipient_pin_dismiss_unverified_notice(&shown).unwrap();
            assert_eq!(db.recipient_pin_get("a").unwrap(), Some(changed));
            assert_eq!(
                db.recipient_pin_get("a").unwrap().unwrap().unverified_notice,
                UNVERIFIED_NOTICE_PENDING
            );

            let shown_again = db.recipient_pin_unverified_notice_marks().unwrap();
            assert_ne!(shown_again, shown);
            db.recipient_pin_dismiss_unverified_notice(&shown_again).unwrap();
            assert_eq!(
                db.recipient_pin_get("a").unwrap().unwrap().unverified_notice,
                UNVERIFIED_NOTICE_SHOWN
            );
        }
    }

    #[test]
    fn sending_with_the_same_keys_does_not_bring_back_a_dismissed_notice() {
        use crate::crypto::recipient_trust::RecipientPin;
        let (_d, db) = open_db();
        let first = pin_with_pending_notice("first");
        db.recipient_pin_put("a", &first).unwrap();
        let shown = db.recipient_pin_unverified_notice_marks().unwrap();
        db.recipient_pin_put(
            "a",
            &RecipientPin { opk_seen: true, opk_grace_at: 1_790_000_000, ..first },
        )
        .unwrap();
        db.recipient_pin_dismiss_unverified_notice(&shown).unwrap();
        assert!(db.recipient_pin_unverified_notice_marks().unwrap().is_empty());
    }

    #[test]
    fn folder_metadata_is_read_without_touching_message_bodies() {
        let (_d, db) = open_db();
        let plan: Vec<String> = db
            .with_conn(|conn| {
                let mut stmt = conn.prepare(
                    "EXPLAIN QUERY PLAN SELECT m.aster_id, m.folder, m.subject, m.sender, m.recipients, m.date, m.size, m.flags, m.raw_headers, m.thread_id, m.attachments_state
                     FROM message_cache m WHERE m.folder = 'archive'",
                )?;
                let rows = stmt.query_map([], |r| r.get::<_, String>(3))?;
                rows.collect::<Result<Vec<_>, _>>()
            })
            .unwrap();
        assert!(plan.iter().any(|step| step.contains("COVERING INDEX idx_message_cache_folder_meta")), "{:?}", plan);
    }

    #[test]
    fn clear_all_user_data_wipes_everything() {
        let (_d, db) = open_db();
        insert(&db, "a1", "inbox");
        db.outbox_insert(b"mime", "from@x", "to@x").unwrap();
        db.clear_all_user_data().unwrap();
        assert_eq!(db.count_cached_messages("inbox").unwrap(), 0);
        assert!(db.outbox_list_pending().unwrap().is_empty());
    }

    fn schema_tables(db: &Database) -> Vec<String> {
        db.with_conn(|conn| {
            let mut stmt = conn.prepare(
                "SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name",
            )?;
            let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
            rows.collect::<Result<Vec<_>, _>>()
        })
        .unwrap()
    }

    fn history_tables() -> Vec<&'static str> {
        history::HISTORY_CLEAR_SQL
            .split(';')
            .filter_map(|stmt| stmt.trim().strip_prefix("DELETE FROM "))
            .map(str::trim)
            .collect()
    }

    const FTS_SHADOW_TABLES: &[&str] = &[
        "message_fts_config",
        "message_fts_content",
        "message_fts_data",
        "message_fts_docsize",
        "message_fts_idx",
    ];

    #[test]
    fn every_schema_table_is_wiped_on_sign_out() {
        let (_d, db) = open_db();
        let history = history_tables();
        assert!(!history.is_empty());
        let missed: Vec<String> = schema_tables(&db)
            .into_iter()
            .filter(|t| !USER_DATA_TABLES.contains(&t.as_str()))
            .filter(|t| !OPENING_RECORD_TABLES.contains(&t.as_str()))
            .filter(|t| !history.contains(&t.as_str()))
            .filter(|t| !FTS_SHADOW_TABLES.contains(&t.as_str()))
            .collect();
        assert!(missed.is_empty(), "tables not wiped by clear_all_user_data: {:?}", missed);
    }

    #[test]
    fn clear_all_user_data_forgets_append_pins() {
        let (_d, db) = open_db();
        let since = std::time::Instant::now();
        db.pin_appended("a1", "INBOX");
        db.clear_all_user_data().unwrap();
        assert_eq!(db.unless_appended_since("a1", since, || 1), Some(1));
    }

    #[test]
    fn clear_all_user_data_leaves_no_account_rows() {
        let (_d, db) = open_db();
        db.upsert_cached_message("a1", "inbox", Some("zebrasecret"), Some("from@x"), Some("to@x"), None, 10, Some("quokkabody"), None)
            .unwrap();
        db.outbox_insert(b"mime", "from@x", "to@x").unwrap();
        db.with_conn(|conn| {
            conn.execute_batch(
                "INSERT INTO custom_folder (label_token, server_id, name) VALUES ('lt', 'sid', 'Private Folder');
                 INSERT INTO jmap_mailbox (id, name, folder_label) VALUES ('mb', 'Private Folder', 'lt');
                 INSERT INTO recipient_key_pin (pin_id, identity_fingerprint, owner_fingerprint, updated_at) VALUES ('p', 'if', 'of', 1);
                 INSERT INTO jmap_change_log (type, state, object_id, op, ts) VALUES ('Email', 1, 'a1', 'created', 1);
                 INSERT INTO listing_member (listing, aster_id) VALUES ('inbox', 'a1');",
            )
        })
        .unwrap();
        db.clear_all_user_data().unwrap();
        for table in schema_tables(&db) {
            if table == "message_fts_config" || table == "message_fts_data" || OPENING_RECORD_TABLES.contains(&table.as_str()) {
                continue;
            }
            let count: i64 = db
                .with_conn(|conn| conn.query_row(&format!("SELECT COUNT(*) FROM \"{}\"", table), [], |r| r.get(0)))
                .unwrap();
            assert_eq!(count, 0, "{} still holds rows", table);
        }
        let leaked: i64 = db
            .with_conn(|conn| {
                conn.query_row(
                    "SELECT COUNT(*) FROM message_fts_data WHERE instr(block, CAST('zebrasecret' AS BLOB)) > 0 OR instr(block, CAST('quokkabody' AS BLOB)) > 0",
                    [],
                    |r| r.get(0),
                )
            })
            .unwrap();
        assert_eq!(leaked, 0);
    }

    #[test]
    fn outbox_insert_and_get() {
        let (_d, db) = open_db();
        let id = db.outbox_insert(b"raw", "from@x", "to@y").unwrap();
        let row = db.outbox_get(id).unwrap().unwrap();
        assert_eq!(row.raw_mime, b"raw");
        assert_eq!(row.envelope_from, "from@x");
        assert_eq!(row.envelope_to, "to@y");
        assert_eq!(row.status, "pending");
        assert_eq!(row.attempts, 0);
        assert!(db.outbox_get(99999).unwrap().is_none());
    }

    #[test]
    fn outbox_list_pending_includes_states() {
        let (_d, db) = open_db();
        let id1 = db.outbox_insert(b"a", "f", "t").unwrap();
        let id2 = db.outbox_insert(b"b", "f", "t").unwrap();
        db.outbox_mark_sent(id1).unwrap();
        let pending = db.outbox_list_pending().unwrap();
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].id, id2);
    }

    #[test]
    fn outbox_pending_count_matches_the_pending_list() {
        let (_d, db) = open_db();
        assert_eq!(db.outbox_pending_count().unwrap(), 0);
        let sent = db.outbox_insert(b"a", "f", "t").unwrap();
        let sending = db.outbox_insert(b"b", "f", "t").unwrap();
        let failed = db.outbox_insert(b"c", "f", "t").unwrap();
        db.outbox_insert(b"d", "f", "t").unwrap();
        db.outbox_mark_sent(sent).unwrap();
        db.outbox_mark_sending(sending, None).unwrap();
        db.outbox_mark_failed(failed, "refused").unwrap();
        assert_eq!(db.outbox_pending_count().unwrap(), 3);
        assert_eq!(db.outbox_pending_count().unwrap(), db.outbox_list_pending().unwrap().len());
    }

    #[test]
    fn outbox_mark_sending_transitions() {
        let (_d, db) = open_db();
        let id = db.outbox_insert(b"a", "f", "t").unwrap();
        assert_eq!(db.outbox_mark_sending(id, None).unwrap(), 1);
        assert_eq!(db.outbox_get(id).unwrap().unwrap().status, "sending");
        assert_eq!(db.outbox_mark_sending(id, None).unwrap(), 0, "already sending cannot re-mark");
    }

    #[test]
    fn outbox_mark_sent_and_failed() {
        let (_d, db) = open_db();
        let id = db.outbox_insert(b"a", "f", "t").unwrap();
        db.outbox_mark_sent(id).unwrap();
        let row = db.outbox_get(id).unwrap().unwrap();
        assert_eq!(row.status, "sent");
        assert!(row.last_error.is_none());

        let id2 = db.outbox_insert(b"b", "f", "t").unwrap();
        db.outbox_mark_failed(id2, "boom").unwrap();
        let row2 = db.outbox_get(id2).unwrap().unwrap();
        assert_eq!(row2.status, "failed");
        assert_eq!(row2.last_error.as_deref(), Some("boom"));
    }

    #[test]
    fn outbox_try_later_records_the_attempt_and_requeues() {
        let (_d, db) = open_db();
        let id = db.outbox_insert(b"a", "f", "t").unwrap();
        db.outbox_mark_sending(id, None).unwrap();
        db.outbox_try_later(id, 1, "retry").unwrap();
        let row = db.outbox_get(id).unwrap().unwrap();
        assert_eq!(row.attempts, 1);
        assert_eq!(row.status, "pending");
        assert_eq!(row.last_error.as_deref(), Some("retry"));
    }

    #[test]
    fn outbox_reset_stale_sending_reclaims_row() {
        let (_d, db) = open_db();
        let id = db.outbox_insert(b"a", "f", "t").unwrap();
        db.outbox_mark_sending(id, None).unwrap();
        let n = db.outbox_reset_stale_sending(0).unwrap();
        assert_eq!(n, 1);
        assert_eq!(db.outbox_get(id).unwrap().unwrap().status, "pending");
    }

    #[test]
    fn a_send_claimed_before_the_clock_moved_back_is_reclaimed() {
        let (_d, db) = open_db();
        let id = db.outbox_insert(b"a", "f", "t").unwrap();
        db.outbox_mark_sending(id, None).unwrap();
        db.with_conn(|conn| {
            conn.execute(
                "UPDATE outbox SET last_attempt_at = last_attempt_at + 86400, queued_at = queued_at + 86400",
                [],
            )
        })
        .unwrap();
        assert_eq!(db.outbox_reset_stale_sending(600).unwrap(), 1);
        assert_eq!(db.outbox_get(id).unwrap().unwrap().status, "pending");
    }

    #[test]
    fn outbox_stats_buckets() {
        let (_d, db) = open_db();
        let id1 = db.outbox_insert(b"a", "f", "t").unwrap();
        let id2 = db.outbox_insert(b"b", "f", "t").unwrap();
        let id3 = db.outbox_insert(b"c", "f", "t").unwrap();
        db.outbox_mark_sent(id1).unwrap();
        db.outbox_mark_failed(id2, "e").unwrap();
        let _ = id3;
        let stats = db.outbox_stats().unwrap();
        assert_eq!(stats.pending, 1);
        assert_eq!(stats.failed, 1);
        assert_eq!(stats.sent_24h, 1);
    }

    #[test]
    fn a_reader_is_not_starved_by_a_sync_hammering_the_connection() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::Arc;
        use std::time::{Duration, Instant};

        let (dir, db) = open_db();
        for i in 0..200 {
            insert(&db, &format!("m{}", i), "inbox");
        }
        let db = Arc::new(db);
        let stop = Arc::new(AtomicBool::new(false));

        let mut hammers = Vec::new();
        for _ in 0..4 {
            let db = db.clone();
            let stop = stop.clone();
            hammers.push(std::thread::spawn(move || {
                while !stop.load(Ordering::Relaxed) {
                    let _ = db.with_conn(|c| {
                        c.query_row("SELECT COUNT(*) FROM cached_messages", [], |r| {
                            r.get::<_, i64>(0)
                        })
                    });
                }
            }));
        }

        std::thread::sleep(Duration::from_millis(300));

        let mut worst = Duration::ZERO;
        for _ in 0..40 {
            let started = Instant::now();
            let _ = db.count_cached_messages("inbox");
            worst = worst.max(started.elapsed());
            std::thread::sleep(Duration::from_millis(25));
        }

        stop.store(true, Ordering::Relaxed);
        for h in hammers {
            h.join().unwrap();
        }
        drop(dir);

        assert!(
            worst < Duration::from_secs(1),
            "a connection waited {:?} for the database while a sync held it;              an IMAP client sees this as dead air and times out",
            worst
        );
    }

    #[test]
    fn sign_out_wipe_empties_the_log_and_leaves_no_free_pages() {
        let (dir, db) = open_db();
        for i in 0..400 {
            insert(&db, &format!("secret-{:04}-{}", i, "x".repeat(300)), "inbox");
        }
        let wal = dir.path().join("bridge.db-wal");
        assert!(std::fs::metadata(&wal).map(|m| m.len()).unwrap_or(0) > 0);
        db.clear_all_user_data().unwrap();
        assert_eq!(std::fs::metadata(&wal).map(|m| m.len()).unwrap_or(0), 0);
        let free: i64 = db.with_conn(|c| c.query_row("PRAGMA freelist_count", [], |r| r.get(0))).unwrap();
        assert_eq!(free, 0);
        let secure: i64 = db.with_conn(|c| c.query_row("PRAGMA secure_delete", [], |r| r.get(0))).unwrap();
        assert_eq!(secure, 1);
        assert!(db.get_cached_message("secret-0000-x").unwrap().is_none());
    }

    #[tokio::test]
    async fn sign_out_deletes_old_database_copies_and_keeps_other_files() {
        let (dir, db) = open_db();
        let copies = [
            "bridge.db.unreadable.1",
            "bridge.db.incompatible.2",
            "bridge.db.incompatible.2-wal",
            "bridge.db.incompatible.2-shm",
            "bridge.db.enc",
        ];
        for name in copies {
            std::fs::write(dir.path().join(name), b"old account data").unwrap();
        }
        std::fs::write(dir.path().join("bridge.dbx"), b"keep").unwrap();
        std::fs::write(dir.path().join("config.toml"), b"keep").unwrap();
        db.clear_user_data_or_defer(dir.path()).await.unwrap();
        for name in copies {
            assert!(!dir.path().join(name).exists(), "{} survived sign-out", name);
        }
        assert!(dir.path().join("bridge.dbx").exists());
        assert!(dir.path().join("config.toml").exists());
        assert!(dir.path().join("bridge.db").exists());
    }

    #[test]
    fn sign_out_deletes_a_copy_quarantined_for_a_wrong_key() {
        let dir = tempfile::tempdir().unwrap();
        drop(Database::open_with_key(dir.path(), &[1u8; 32]).unwrap());
        let db = Database::open_with_key(dir.path(), &[2u8; 32]).unwrap();
        let unreadable = |dir: &Path| {
            std::fs::read_dir(dir)
                .unwrap()
                .filter_map(|e| e.ok())
                .filter(|e| e.file_name().to_string_lossy().starts_with("bridge.db.unreadable."))
                .count()
        };
        assert_eq!(unreadable(dir.path()), 1);
        db.clear_all_user_data().unwrap();
        assert_eq!(unreadable(dir.path()), 0);
    }

    #[test]
    fn destroying_the_cache_removes_every_database_file() {
        let (dir, db) = open_db();
        insert(&db, "a1", "inbox");
        drop(db);
        std::fs::write(dir.path().join("bridge.db.incompatible.9"), b"old").unwrap();
        std::fs::write(dir.path().join("bridge.db-journal"), b"old").unwrap();
        std::fs::write(dir.path().join("bridge.dbx"), b"keep").unwrap();
        destroy_cache_files(dir.path()).unwrap();
        let left: Vec<String> = std::fs::read_dir(dir.path())
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().to_string())
            .collect();
        assert_eq!(left, vec!["bridge.dbx".to_string()]);
    }

    fn slot_tags() -> Vec<CustomTag> {
        vec![
            named_tag("t-atencao", "Aten\u{E7}\u{E3}o"),
            named_tag("t-trabalho", "\u{1F4BC} Trabalho"),
            named_tag("t-tarde", "Mais tarde"),
            named_tag("t-despesas", "Despesas"),
        ]
    }

    #[test]
    fn builtin_tag_keywords_follow_their_matched_labels() {
        let (_d, db) = open_db();
        insert(&db, "t-x", "inbox");
        insert(&db, "t-y", "inbox");
        db.replace_custom_tags(&slot_tags()).unwrap();
        assert_eq!(
            db.builtin_tag_slots().unwrap(),
            vec![None, Some("t-trabalho".to_string()), None, None, Some("t-tarde".to_string())]
        );

        db.add_message_tag(&["t-x".to_string()], "t-tarde").unwrap();
        let fetched = db.folder_keywords("inbox").unwrap().remove("t-x").unwrap();
        assert!(fetched.contains(&"$label5".to_string()), "{:?}", fetched);
        let fetched = db.keywords_for_messages(&["t-x".to_string()]).unwrap().remove("t-x").unwrap();
        assert!(fetched.contains(&"$label5".to_string()), "{:?}", fetched);

        db.set_message_keywords("t-y", &["$Label5".to_string(), "$label1".to_string(), "$label3".to_string()])
            .unwrap();
        assert_eq!(db.message_keywords("t-y").unwrap(), vec!["$label1", "$label3"]);
    }

    #[test]
    fn choosing_a_label_for_a_builtin_tag_maps_moves_and_turns_off() {
        let (_d, db) = open_db();
        insert(&db, "t-x", "inbox");
        insert(&db, "t-y", "inbox");
        db.replace_custom_tags(&slot_tags()).unwrap();
        db.add_message_tag(&["t-x".to_string()], "t-atencao").unwrap();
        db.add_message_tag(&["t-y".to_string()], "t-trabalho").unwrap();

        assert!(db.set_builtin_tag_slot(0, Some(&crate::tags::SlotOverride::Off)).is_err());
        assert!(db.set_builtin_tag_slot(6, Some(&crate::tags::SlotOverride::Off)).is_err());
        assert!(db
            .set_builtin_tag_slot(1, Some(&crate::tags::SlotOverride::Label("t-missing".to_string())))
            .is_err());

        let changed = db
            .set_builtin_tag_slot(1, Some(&crate::tags::SlotOverride::Label("t-atencao".to_string())))
            .unwrap();
        assert_eq!(changed, vec!["t-x".to_string()]);
        assert_eq!(db.builtin_tag_slots().unwrap()[0].as_deref(), Some("t-atencao"));
        let fetched = db.folder_keywords("inbox").unwrap().remove("t-x").unwrap();
        assert!(fetched.contains(&"$label1".to_string()), "{:?}", fetched);

        let changed = db
            .set_builtin_tag_slot(4, Some(&crate::tags::SlotOverride::Label("t-atencao".to_string())))
            .unwrap();
        assert_eq!(changed, vec!["t-x".to_string()]);
        let slots = db.builtin_tag_slots().unwrap();
        assert_eq!(slots[0], None);
        assert_eq!(slots[3].as_deref(), Some("t-atencao"));
        let fetched = db.folder_keywords("inbox").unwrap().remove("t-x").unwrap();
        assert!(fetched.contains(&"$label4".to_string()), "{:?}", fetched);
        assert!(!fetched.contains(&"$label1".to_string()), "{:?}", fetched);

        let changed = db.set_builtin_tag_slot(2, Some(&crate::tags::SlotOverride::Off)).unwrap();
        assert_eq!(changed, vec!["t-y".to_string()]);
        assert_eq!(db.builtin_tag_slots().unwrap()[1], None);
        let fetched = db.folder_keywords("inbox").unwrap().remove("t-y").unwrap();
        assert!(!fetched.contains(&"$label2".to_string()), "{:?}", fetched);

        let changed = db.set_builtin_tag_slot(2, None).unwrap();
        assert_eq!(changed, vec!["t-y".to_string()]);
        assert_eq!(db.builtin_tag_slots().unwrap()[1].as_deref(), Some("t-trabalho"));
        assert!(db.set_builtin_tag_slot(2, None).unwrap().is_empty());

        db.replace_custom_tags(&slot_tags()[1..]).unwrap();
        assert_eq!(db.builtin_tag_slots().unwrap()[3], None);

        db.clear_all_user_data().unwrap();
        assert!(db.builtin_tag_slot_overrides().unwrap().is_empty());
    }
}
