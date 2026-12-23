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
use std::path::Path;

use uuid::Uuid;

use crate::auth::vault_floor;
use crate::db::Database;
use crate::mcp::keys;

pub(crate) const OWNER_KEY: &str = "data_owner";

pub fn settle(db: &Database, data_dir: &Path) -> Result<(), String> {
    if db.get_sync_state(OWNER_KEY)?.is_some() {
        return Ok(());
    }
    let accounts: Vec<String> = vault_floor::known_accounts(data_dir).iter().map(Uuid::to_string).collect();
    match accounts.is_empty() {
        true => Ok(()),
        false => db.set_sync_state(OWNER_KEY, &accounts.join(",")),
    }
}

pub fn take_over(
    db: &Database,
    data_dir: &Path,
    user_id: &str,
    last_known: Option<&str>,
) -> Result<bool, String> {
    let recorded = db.get_sync_state(OWNER_KEY)?;
    let is_other = |owners: &str| !owners.split(',').any(|owner| owner == user_id);
    let has_changed = [recorded.as_deref(), last_known].into_iter().flatten().any(is_other);
    let needs_clear = has_changed || Database::clear_pending(data_dir);
    if needs_clear {
        if let Err(error) = clear(db, data_dir) {
            keep_owner(db, recorded.as_deref().or(last_known));
            return Err(error);
        }
    }
    record(db, user_id)?;
    Ok(needs_clear)
}

pub fn record(db: &Database, user_id: &str) -> Result<(), String> {
    db.set_sync_state(OWNER_KEY, user_id)
}

fn keep_owner(db: &Database, owner: Option<&str>) {
    if let Some(Err(error)) = owner.map(|owner| record(db, owner)) {
        tracing::warn!(error, "the owner of the stored data could not be saved");
    }
}

fn clear(db: &Database, data_dir: &Path) -> Result<(), String> {
    db.clear_all_user_data()?;
    if let Err(error) = keys::remove_all(data_dir) {
        tracing::warn!("the keys of the previous account's AI apps weren't deleted: {}", error);
    }
    Database::end_pending_clear(data_dir)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mcp::apps;
    use crate::mcp::policy::Mode;

    const ONE: &str = "8d4f2b1e-3c6a-4e5f-9a7b-1c2d3e4f5a6b";
    const TWO: &str = "1b9d6bcd-bbfd-4b2d-9b5d-ab8dfbbd4bed";
    const THREE: &str = "6f1c2c5e-8f0a-4a55-9a51-0d6d0f5b7a11";

    struct Place {
        dir: tempfile::TempDir,
        db: Database,
        app_id: String,
    }

    impl Place {
        fn used() -> Self {
            let dir = tempfile::tempdir().unwrap();
            let db = open(dir.path());
            let added = apps::connect(&db, "Claude", Mode::AskFirst, 1).unwrap();
            keys::save(dir.path(), &added.app.id, &added.token).unwrap();
            db.set_sync_state("cursor", "last").unwrap();
            Place { dir, db, app_id: added.app.id }
        }

        fn take_over(&self, user_id: &str) -> Result<bool, String> {
            take_over(&self.db, self.dir.path(), user_id, None)
        }

        fn settle(&self) {
            settle(&self.db, self.dir.path()).unwrap();
        }

        fn remember(&self, user_id: &str) {
            let folder = self.dir.path().join("vault_floor");
            std::fs::create_dir_all(&folder).unwrap();
            std::fs::write(folder.join(format!("{}.json", user_id.replace('-', ""))), b"{}").unwrap();
        }

        fn rename(&self, from: &str, to: &str) {
            let change = format!("ALTER TABLE {from} RENAME TO {to};");
            self.db.with_conn(|conn| conn.execute_batch(&change)).unwrap();
        }

        async fn fail_to_sign_out(&self) {
            self.rename("outbox", "outbox_aside");
            assert!(self.db.clear_user_data_or_defer(self.dir.path()).await.is_err());
        }

        fn has_its_data(&self) -> bool {
            let has_app = !apps::list(&self.db).unwrap().is_empty();
            let has_key = keys::load(self.dir.path(), &self.app_id).unwrap().is_some();
            let has_mail = self.db.get_sync_state("cursor").unwrap().is_some();
            assert!(has_app == has_key && has_key == has_mail, "{has_app} {has_key} {has_mail}");
            has_app
        }
    }

    fn open(dir: &Path) -> Database {
        Database::open_with_key(dir, &[7u8; 32]).unwrap()
    }

    #[test]
    fn the_same_account_keeps_everything() {
        let place = Place::used();
        assert_eq!(place.take_over(ONE), Ok(false));
        assert_eq!(place.take_over(ONE), Ok(false));
        assert!(place.has_its_data());
    }

    #[test]
    fn a_different_account_starts_empty_even_after_a_restart() {
        let mut place = Place::used();
        place.take_over(ONE).unwrap();
        place.db = open(place.dir.path());
        assert_eq!(place.take_over(TWO), Ok(true));
        assert!(!place.has_its_data());
        assert_eq!(place.take_over(TWO), Ok(false));
        assert_eq!(place.take_over(ONE), Ok(true));
    }

    #[test]
    fn a_cache_repair_keeps_the_owner() {
        let place = Place::used();
        place.take_over(ONE).unwrap();
        place.db.repair_cache().unwrap();
        assert!(place.db.get_sync_state("cursor").unwrap().is_none());
        assert_eq!(place.take_over(TWO), Ok(true));
    }

    #[test]
    fn data_without_an_owner_goes_to_the_account_that_was_here() {
        let place = Place::used();
        place.remember(ONE);
        place.settle();
        assert_eq!(place.take_over(ONE), Ok(false));
        assert!(place.has_its_data());

        let place = Place::used();
        place.remember(ONE);
        place.settle();
        place.remember(TWO);
        place.settle();
        assert_eq!(place.take_over(TWO), Ok(true));
        assert!(!place.has_its_data());
    }

    #[test]
    fn data_is_kept_when_its_owner_is_not_certain() {
        let place = Place::used();
        place.settle();
        assert_eq!(place.take_over(ONE), Ok(false));
        assert!(place.has_its_data());

        let place = Place::used();
        place.remember(ONE);
        place.remember(TWO);
        place.settle();
        assert_eq!(place.take_over(TWO), Ok(false));
        assert!(place.has_its_data());
        assert_eq!(place.take_over(ONE), Ok(true));

        let place = Place::used();
        place.remember(ONE);
        place.remember(TWO);
        place.settle();
        assert_eq!(place.take_over(THREE), Ok(true));
    }

    #[test]
    fn a_failed_clear_leaves_the_old_owner_in_place() {
        let place = Place::used();
        place.take_over(ONE).unwrap();
        place.rename("outbox", "outbox_aside");
        assert!(place.take_over(TWO).is_err());
        assert!(place.has_its_data());
        place.rename("outbox_aside", "outbox");
        assert_eq!(place.take_over(TWO), Ok(true));
        assert!(!place.has_its_data());
    }

    #[tokio::test]
    async fn signing_in_finishes_the_clearing_that_a_sign_out_could_not() {
        for user_id in [ONE, TWO] {
            let place = Place::used();
            place.take_over(ONE).unwrap();
            place.fail_to_sign_out().await;
            place.rename("outbox_aside", "outbox");

            assert_eq!(place.take_over(user_id), Ok(true));
            assert!(!place.has_its_data());
            assert!(!Database::clear_pending(place.dir.path()));

            place.db.set_sync_state("cursor", "new").unwrap();
            assert_eq!(place.db.finish_pending_clear(place.dir.path(), false), Ok(false));
            assert_eq!(place.take_over(user_id), Ok(false));
            assert_eq!(place.db.get_sync_state("cursor").unwrap().as_deref(), Some("new"));
        }
    }

    #[tokio::test]
    async fn nobody_signs_in_while_an_unfinished_clearing_still_fails() {
        let place = Place::used();
        place.take_over(ONE).unwrap();
        place.fail_to_sign_out().await;

        assert!(place.take_over(ONE).is_err());
        assert!(place.has_its_data());
        assert!(Database::clear_pending(place.dir.path()));

        place.rename("outbox_aside", "outbox");
        assert_eq!(place.take_over(ONE), Ok(true));
        assert!(!place.has_its_data());
    }

    #[tokio::test]
    async fn nobody_signs_in_while_the_note_about_clearing_stays() {
        let place = Place::used();
        place.take_over(ONE).unwrap();
        let note = place.dir.path().join("user_data_clear_pending");
        std::fs::create_dir_all(note.join("inside")).unwrap();

        assert!(place.take_over(ONE).is_err());
        assert!(place.db.clear_user_data_or_defer(place.dir.path()).await.is_err());

        std::fs::remove_dir_all(&note).unwrap();
        assert_eq!(place.take_over(ONE), Ok(false));
    }

    #[test]
    fn an_owner_the_caller_knows_counts_too() {
        let place = Place::used();
        assert_eq!(take_over(&place.db, place.dir.path(), ONE, Some(ONE)), Ok(false));
        assert!(place.has_its_data());
        assert_eq!(take_over(&place.db, place.dir.path(), ONE, Some(TWO)), Ok(true));
        assert!(!place.has_its_data());
    }
}
