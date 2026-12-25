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
use rusqlite::params;
use serde_json::Value;

use super::blocks::sender_value;
use super::policy::Recipients;
use crate::address::split_address_list;
use crate::db::Database;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Own {
    pub default: String,
    pub addresses: Vec<String>,
}

impl Own {
    pub fn holds(&self, address: &str) -> bool {
        self.addresses
            .iter()
            .any(|own| sender_value(own).as_deref() == Some(address))
    }
}

pub fn standing(
    db: &Database,
    app_id: &str,
    own: &Own,
    addresses: &[String],
) -> Result<Recipients, String> {
    let allowed = always_allowed(db, app_id)?;
    let others: Vec<&String> = addresses
        .iter()
        .filter(|one| !own.holds(one) && !allowed.contains(one))
        .collect();
    if others.is_empty() {
        return Ok(Recipients::AlwaysAllowed);
    }
    for address in others {
        if !wrote_to(db, own, address)? {
            return Ok(Recipients::SomeNew);
        }
    }
    Ok(Recipients::AllKnown)
}

fn wrote_to(db: &Database, own: &Own, address: &str) -> Result<bool, String> {
    db.with_conn(|conn| {
        let mut found = conn.prepare_cached(
            "SELECT sender, recipients, raw_headers FROM message_cache
             WHERE folder = 'sent'
               AND (instr(lower(coalesce(recipients, '')), ?1) > 0
                    OR instr(lower(coalesce(raw_headers, '')), ?1) > 0)",
        )?;
        let mut rows = found.query([address])?;
        while let Some(row) = rows.next()? {
            let text = |column| row.get::<_, Option<String>>(column).map(Option::unwrap_or_default);
            let from_the_user = addresses_of(&text(0)?).iter().any(|one| own.holds(one));
            if from_the_user && was_sent_to(&text(1)?, &text(2)?, address) {
                return Ok(true);
            }
        }
        Ok(false)
    })
}

fn was_sent_to(recipients: &str, headers: &str, address: &str) -> bool {
    let headers: Value = serde_json::from_str(headers).unwrap_or_default();
    let copied = ["cc", "bcc"].into_iter().filter_map(|name| headers[name].as_str());
    std::iter::once(recipients)
        .chain(copied)
        .any(|list| addresses_of(list).iter().any(|one| one == address))
}

pub(super) fn unreadable_in(list: &str) -> Option<String> {
    list.split(',')
        .map(str::trim)
        .find(|entry| !entry.is_empty() && addresses_of(entry).len() != 1)
        .map(str::to_string)
}

pub(super) fn addresses_of(list: &str) -> Vec<String> {
    split_address_list(list)
        .iter()
        .filter_map(|entry| {
            let entry = entry.trim();
            let bare = entry
                .strip_suffix('>')
                .and_then(|rest| rest.rsplit_once('<'))
                .map_or(entry, |(_, bare)| bare);
            sender_value(bare)
        })
        .collect()
}

pub fn allow_always(
    db: &Database,
    app_id: &str,
    addresses: &[String],
    now: i64,
) -> Result<(), String> {
    db.with_conn(|conn| {
        let tx = conn.unchecked_transaction()?;
        for address in addresses {
            tx.execute(
                "INSERT OR IGNORE INTO mcp_allowed (app_id, address, created_at)
                 VALUES (?1, ?2, ?3)",
                params![app_id, address, now],
            )?;
        }
        tx.commit()
    })
}

pub fn always_allowed(db: &Database, app_id: &str) -> Result<Vec<String>, String> {
    db.with_conn(|conn| {
        conn.prepare_cached("SELECT address FROM mcp_allowed WHERE app_id = ?1 ORDER BY address")?
            .query_map([app_id], |row| row.get(0))?
            .collect()
    })
}

pub fn forget(db: &Database, app_id: &str, address: &str) -> Result<bool, String> {
    db.with_conn(|conn| {
        conn.execute(
            "DELETE FROM mcp_allowed WHERE app_id = ?1 AND address = ?2 COLLATE NOCASE",
            [app_id, address.trim()],
        )
        .map(|removed| removed > 0)
    })
}
