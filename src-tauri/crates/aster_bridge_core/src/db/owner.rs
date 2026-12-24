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
use rusqlite::OptionalExtension;

use super::{Database, USER_DATA_TABLES};
use crate::address::parse_mailbox;
use crate::crypto::recipient_trust::canonical_pin_address;

pub(crate) const OWNER_KEY: &str = "cache_owner";
const PAIRING_KEY: &str = "cache_pairing";
const TABLES_FILLED_WITHOUT_AN_ACCOUNT: &[&str] =
    &["message_fts", "sync_state", "jmap_mailbox", "jmap_state", "sqlite_sequence"];

impl Database {
    pub fn note_pairing(&self, device_id: &str) -> Result<(), String> {
        self.set_sync_state(PAIRING_KEY, device_id)
    }

    pub fn record_cache_owner(&self, user_id: &str) -> Result<(), String> {
        self.with_conn(|conn| {
            let tx = conn.unchecked_transaction()?;
            tx.execute(
                "INSERT INTO sync_state (key, value) VALUES (?1, ?2)
                 ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                [OWNER_KEY, user_id],
            )?;
            tx.execute("DELETE FROM sync_state WHERE key = ?1", [PAIRING_KEY])?;
            tx.commit()
        })
    }

    pub fn cache_belongs_to(
        &self,
        user_id: &str,
        device_id: &str,
        addresses: &[String],
    ) -> Result<bool, String> {
        if let Some(owner) = self.get_sync_state(OWNER_KEY)? {
            let owners: Vec<&str> = owner.split(',').collect();
            if !owners.contains(&user_id) {
                return Ok(false);
            }
            if owners.len() == 1 {
                return Ok(true);
            }
        }
        let newly_paired = self.get_sync_state(PAIRING_KEY)?.as_deref() == Some(device_id);
        if !newly_paired || self.holds_no_user_data()? {
            return Ok(true);
        }
        let accounts = self.accounts_with_openings()?;
        if !accounts.is_empty() {
            if !accounts.iter().any(|account| account == user_id) {
                return Ok(false);
            }
            if accounts.len() == 1 {
                return Ok(true);
            }
        }
        let own: Vec<String> = addresses
            .iter()
            .filter(|address| !address.trim().is_empty())
            .map(|address| canonical_pin_address(address))
            .collect();
        Ok(self
            .sending_addresses()?
            .iter()
            .any(|sender| own.contains(&canonical_pin_address(&parse_mailbox(sender).1))))
    }

    fn holds_no_user_data(&self) -> Result<bool, String> {
        self.with_conn(|conn| {
            for table in USER_DATA_TABLES {
                if TABLES_FILLED_WITHOUT_AN_ACCOUNT.contains(table) {
                    continue;
                }
                let filled = conn
                    .query_row(&format!("SELECT 1 FROM {} LIMIT 1", table), [], |r| r.get::<_, i64>(0))
                    .optional()?
                    .is_some();
                if filled {
                    return Ok(false);
                }
            }
            Ok(true)
        })
    }

    fn sending_addresses(&self) -> Result<Vec<String>, String> {
        self.text_rows(
            "SELECT sender FROM message_cache WHERE folder = 'sent' AND TRIM(COALESCE(sender, '')) <> ''
             UNION SELECT envelope_from FROM outbox WHERE TRIM(envelope_from) <> ''",
        )
    }

    fn accounts_with_openings(&self) -> Result<Vec<String>, String> {
        self.text_rows(
            "SELECT account_id FROM opened_bootstrap UNION SELECT account_id FROM opening_record_settled",
        )
    }

    fn text_rows(&self, sql: &str) -> Result<Vec<String>, String> {
        self.with_conn(|conn| {
            let mut stmt = conn.prepare(sql)?;
            let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
            rows.collect()
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FIRST: &str = "11111111-1111-4111-8111-111111111111";
    const SECOND: &str = "22222222-2222-4222-8222-222222222222";
    const LINK: &str = "33333333-3333-4333-8333-333333333333";

    fn open_db() -> (tempfile::TempDir, Database) {
        let dir = tempfile::tempdir().unwrap();
        let db = Database::open_with_key(dir.path(), &[7u8; 32]).unwrap();
        (dir, db)
    }

    fn first_addresses() -> Vec<String> {
        vec!["first@example.test".to_string()]
    }

    fn second_addresses() -> Vec<String> {
        vec!["second@example.test".to_string()]
    }

    fn add_message(db: &Database, id: &str, folder: &str, sender: &str) {
        db.upsert_cached_message(id, folder, Some("subj"), Some(sender), Some("to@x"), None, 10, Some("body"), None)
            .unwrap();
    }

    fn add_app_password(db: &Database) {
        db.with_conn(|conn| {
            conn.execute("INSERT INTO app_passwords (id, label, hash) VALUES ('p1', 'Laptop', 'h')", [])
        })
        .unwrap();
    }

    fn rows(db: &Database, table: &str) -> i64 {
        db.with_conn(|conn| conn.query_row(&format!("SELECT COUNT(*) FROM {}", table), [], |r| r.get(0)))
            .unwrap()
    }

    #[tokio::test]
    async fn a_different_account_starts_with_an_empty_cache() {
        let (dir, db) = open_db();
        db.record_cache_owner(FIRST).unwrap();
        add_message(&db, "a1", "inbox", "from@x");
        add_app_password(&db);
        db.outbox_insert(b"mime", "first@example.test", "to@x").unwrap();
        db.note_pairing(LINK).unwrap();

        assert!(!db.cache_belongs_to(SECOND, LINK, &second_addresses()).unwrap());
        db.clear_user_data_or_defer(dir.path()).await.unwrap();
        db.record_cache_owner(SECOND).unwrap();

        for table in ["message_cache", "app_passwords", "outbox"] {
            assert_eq!(rows(&db, table), 0, "{table}");
        }
        assert!(db.cache_belongs_to(SECOND, LINK, &second_addresses()).unwrap());
        assert!(!db.cache_belongs_to(FIRST, LINK, &first_addresses()).unwrap());
    }

    #[test]
    fn a_recorded_owner_keeps_the_cache_when_linking_again() {
        let (_dir, db) = open_db();
        db.record_cache_owner(FIRST).unwrap();
        add_app_password(&db);
        db.note_pairing(LINK).unwrap();
        assert!(db.cache_belongs_to(FIRST, LINK, &[]).unwrap());
    }

    #[test]
    fn an_ordinary_start_keeps_a_cache_without_a_recorded_owner() {
        let (_dir, db) = open_db();
        add_app_password(&db);
        add_message(&db, "s1", "sent", "earlier@example.test");
        assert!(db.cache_belongs_to(FIRST, LINK, &first_addresses()).unwrap());
        db.note_pairing("another-link").unwrap();
        assert!(db.cache_belongs_to(FIRST, LINK, &first_addresses()).unwrap());
        db.record_cache_owner(FIRST).unwrap();
        assert!(db.get_sync_state(PAIRING_KEY).unwrap().is_none());
        assert!(!db.cache_belongs_to(SECOND, LINK, &second_addresses()).unwrap());
    }

    #[test]
    fn sent_mail_shows_whose_cache_it_is_after_linking_again() {
        let (_dir, db) = open_db();
        add_app_password(&db);
        add_message(&db, "s1", "sent", "First Person <First@example.test>");
        add_message(&db, "a1", "inbox", "second@example.test");
        db.note_pairing(LINK).unwrap();
        assert!(db.cache_belongs_to(FIRST, LINK, &first_addresses()).unwrap());
        assert!(!db.cache_belongs_to(SECOND, LINK, &second_addresses()).unwrap());
    }

    #[test]
    fn queued_mail_shows_whose_cache_it_is_after_linking_again() {
        let (_dir, db) = open_db();
        db.outbox_insert(b"mime", "first@example.test", "second@example.test").unwrap();
        db.note_pairing(LINK).unwrap();
        assert!(db.cache_belongs_to(FIRST, LINK, &first_addresses()).unwrap());
        assert!(!db.cache_belongs_to(SECOND, LINK, &second_addresses()).unwrap());
    }

    #[test]
    fn opening_records_show_whose_cache_it_is() {
        let (_dir, db) = open_db();
        add_app_password(&db);
        db.settle_openings(FIRST).unwrap();
        db.note_pairing(LINK).unwrap();
        assert!(db.cache_belongs_to(FIRST, LINK, &first_addresses()).unwrap());
        assert!(!db.cache_belongs_to(SECOND, LINK, &second_addresses()).unwrap());
        db.settle_openings(SECOND).unwrap();
        assert!(!db.cache_belongs_to(FIRST, LINK, &first_addresses()).unwrap());
    }

    #[test]
    fn a_new_link_does_not_take_over_a_cache_of_unknown_origin() {
        let (_dir, db) = open_db();
        db.note_pairing(LINK).unwrap();
        db.seed_jmap_mailboxes().unwrap();
        assert!(db.cache_belongs_to(FIRST, LINK, &first_addresses()).unwrap());
        add_app_password(&db);
        assert!(!db.cache_belongs_to(FIRST, LINK, &first_addresses()).unwrap());
    }

    #[tokio::test]
    async fn a_failed_clear_is_finished_before_the_next_link() {
        let (dir, db) = open_db();
        db.record_cache_owner(FIRST).unwrap();
        add_app_password(&db);
        db.with_conn(|conn| conn.execute_batch("ALTER TABLE outbox RENAME TO outbox_aside;"))
            .unwrap();
        assert!(db.clear_user_data_or_defer(dir.path()).await.is_err());
        assert!(Database::clear_pending(dir.path()));
        assert!(!db.cache_belongs_to(SECOND, LINK, &second_addresses()).unwrap());

        db.with_conn(|conn| conn.execute_batch("ALTER TABLE outbox_aside RENAME TO outbox;"))
            .unwrap();
        assert!(db.finish_pending_clear(dir.path(), false).unwrap());
        assert_eq!(rows(&db, "app_passwords"), 0);
        db.note_pairing(LINK).unwrap();
        assert!(db.cache_belongs_to(SECOND, LINK, &second_addresses()).unwrap());
    }

    #[test]
    fn cache_repair_keeps_the_recorded_owner() {
        let (_dir, db) = open_db();
        db.record_cache_owner(FIRST).unwrap();
        add_app_password(&db);
        db.repair_cache().unwrap();
        db.note_pairing(LINK).unwrap();
        assert!(db.cache_belongs_to(FIRST, LINK, &[]).unwrap());
        assert!(!db.cache_belongs_to(SECOND, LINK, &second_addresses()).unwrap());
    }
}
