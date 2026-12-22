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
use std::time::Duration;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use chrono::{NaiveDateTime, Utc};
use serde_json::Value;

use super::args::{as_whole, Args};
use super::mail::{as_information, listed, now_line, Answer, Mailbox, Stop, DEFAULT_HITS, MAX_HITS, VISIBLE_BATCH};
use crate::db::Database;
use crate::ics;

pub(super) const LONGEST_WAIT: u64 = 30;
const MOMENT: &str = "%Y-%m-%d %H:%M:%S";

struct Place {
    at: String,
    begun: String,
    id: String,
}

impl Place {
    fn encode(&self) -> String {
        URL_SAFE_NO_PAD.encode([self.at.as_str(), &self.begun, &self.id].join("\n"))
    }

    fn decode(cursor: &str) -> Option<Self> {
        let text = String::from_utf8(URL_SAFE_NO_PAD.decode(cursor).ok()?).ok()?;
        let mut parts = text.splitn(3, '\n').map(str::to_string);
        let place = Place { at: parts.next()?, begun: parts.next()?, id: parts.next()? };
        let is_moment = |text: &str| NaiveDateTime::parse_from_str(text, MOMENT).is_ok();
        (is_moment(&place.at) && is_moment(&place.begun)).then_some(place)
    }
}

pub(super) fn longest_wait(args: &Value) -> Duration {
    let seconds = args.get("wait_seconds").and_then(as_whole).and_then(|seconds| u64::try_from(seconds).ok());
    let has_cursor = args.get("cursor").is_some_and(Value::is_string);
    Duration::from_secs(seconds.filter(|_| has_cursor).unwrap_or(0).min(LONGEST_WAIT))
}

pub(super) fn newest(db: &Database) -> Result<i64, String> {
    db.with_conn(|conn| conn.query_row("SELECT COALESCE(MAX(rowid), 0) FROM message_cache", [], |row| row.get(0)))
}

fn arrived_since(db: &Database, place: &Place) -> Result<Vec<(String, String)>, String> {
    db.with_conn(|conn| {
        conn.prepare(
            "SELECT m.aster_id, m.created_at FROM message_cache m
             WHERE (m.created_at > ?1 OR (m.created_at = ?1 AND m.rowid > COALESCE(
                     (SELECT rowid FROM message_cache WHERE aster_id = ?2 AND created_at = ?1), 0)))
               AND m.folder NOT IN ('sent', 'drafts', 'trash', 'spam')
               AND NOT EXISTS (SELECT 1 FROM jmap_mailbox b WHERE b.folder_label = m.folder
                     AND b.role IN ('sent', 'drafts', 'trash', 'junk'))
               AND COALESCE(julianday(m.date) >= julianday(?3) - 1, 1)
             ORDER BY m.created_at, m.rowid",
        )?
        .query_map([&place.at, &place.id, &place.begun], |row| Ok((row.get(0)?, row.get(1)?)))?
        .collect()
    })
}

fn starting_now(mailbox: &Mailbox<'_>, now: &str) -> Result<Answer, Stop> {
    let at: String = mailbox
        .db
        .with_conn(|conn| conn.query_row("SELECT datetime('now')", [], |row| row.get(0)))?;
    let cursor = Place { begun: at.clone(), at, id: String::new() }.encode();
    Ok(Answer {
        text: format!(
            "{now}\nThis is the starting point. For mail that is already here, use search_mail. To see mail that \
             arrives from now on, call whats_new with cursor \"{cursor}\"."
        ),
        items: 0,
    })
}

pub(super) fn whats_new(mailbox: &Mailbox<'_>, mut args: Args) -> Result<Answer, Stop> {
    let limit = args.number("limit", 1).map_err(Stop::Explain)?.unwrap_or(DEFAULT_HITS).min(MAX_HITS);
    args.number("wait_seconds", 0).map_err(Stop::Explain)?;
    let cursor = args.text("cursor").map_err(Stop::Explain)?;
    args.finish().map_err(Stop::Explain)?;
    let now = now_line(Utc::now(), ics::host_tz());
    let Some(cursor) = cursor else {
        return starting_now(mailbox, &now);
    };
    let place = Place::decode(&cursor).ok_or_else(|| {
        Stop::Explain(
            "The cursor isn't valid. Use the one from the last whats_new result, or leave it out to start from now."
                .to_string(),
        )
    })?;

    let mut found: Vec<(String, String)> = Vec::new();
    for batch in arrived_since(mailbox.db, &place)?.chunks(VISIBLE_BATCH) {
        let ids: Vec<String> = batch.iter().map(|(id, _)| id.clone()).collect();
        let mut visible = mailbox.blocks.visible(mailbox.db, &ids)?.into_iter().peekable();
        found.extend(batch.iter().filter(|(id, _)| visible.next_if_eq(id).is_some()).cloned());
        if found.len() > limit {
            break;
        }
    }
    let ids: Vec<String> = found.iter().take(limit).map(|(id, _)| id.clone()).collect();
    let (text, shown) = listed(mailbox, &ids)?;
    let Some((id, at)) = shown.checked_sub(1).and_then(|last| found.get(last)) else {
        return Ok(Answer {
            text: format!("{now}\nNo new mail. To check again, call whats_new with cursor \"{cursor}\"."),
            items: 0,
        });
    };
    let next = Place { at: at.clone(), begun: place.begun, id: id.clone() }.encode();
    let ending = if found.len() > shown {
        "More mail arrived. To see it"
    } else {
        "To see mail that arrives after this"
    };
    let list = as_information("new messages", text.trim_end());
    Ok(Answer {
        text: format!("{now}\n{list}\n{ending}, call whats_new with cursor \"{next}\"."),
        items: shown,
    })
}
