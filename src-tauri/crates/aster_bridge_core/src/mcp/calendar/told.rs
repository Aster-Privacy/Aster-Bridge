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
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::db::Database;
use crate::mcp::{save_setting, setting};

pub(super) struct Version<'a> {
    pub(super) calendar: Uuid,
    pub(super) name: &'a str,
    pub(super) etag: &'a str,
}

#[derive(Serialize, Deserialize)]
struct Told {
    etag: String,
    people: Vec<String>,
}

impl Version<'_> {
    fn key(&self) -> String {
        format!("told_canceled {} {}", self.calendar, self.name)
    }
}

pub(super) fn people(db: &Database, version: &Version<'_>) -> Result<Vec<String>, String> {
    let saved = db.with_conn(|conn| setting(conn, &version.key()))?;
    let told = saved.and_then(|text| serde_json::from_str::<Told>(&text).ok());
    Ok(told.filter(|told| told.etag == version.etag).map(|told| told.people).unwrap_or_default())
}

pub(super) fn keep(db: &Database, version: &Version<'_>, people: &[String]) {
    let told = Told { etag: version.etag.to_string(), people: people.to_vec() };
    let saved = serde_json::to_string(&told)
        .map_err(|error| error.to_string())
        .and_then(|text| db.with_conn(|conn| save_setting(conn, &version.key(), &text)));
    if let Err(error) = saved {
        tracing::warn!(error, "couldn't save who was told about a canceled event");
    }
}

pub(super) fn forget(db: &Database, version: &Version<'_>) {
    let forgotten = db.with_conn(|conn| conn.execute("DELETE FROM mcp_setting WHERE key = ?1", [version.key()]));
    if let Err(error) = forgotten {
        tracing::warn!(error, "couldn't clear who was told about a canceled event");
    }
}
