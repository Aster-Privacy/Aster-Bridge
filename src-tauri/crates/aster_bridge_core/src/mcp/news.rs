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

const OLDER_MAIL: &str = "Some older mail was added to the mailbox since the last check. It can be delayed mail or mail \
     that finished syncing. To see it, use search_mail.\n";

#[derive(Clone)]
struct Arrival {
    id: String,
    at: String,
    is_new: bool,
}

fn visible(mailbox: &Mailbox<'_>, batch: &[&Arrival]) -> Result<Vec<Arrival>, Stop> {
    let ids: Vec<String> = batch.iter().map(|arrival| arrival.id.clone()).collect();
    let mut visible = mailbox.blocks.visible(mailbox.db, &ids)?.into_iter().peekable();
    let shown = batch.iter().filter(|arrival| visible.next_if_eq(&arrival.id).is_some());
    Ok(shown.map(|arrival| (*arrival).clone()).collect())
}

fn latest_older(mailbox: &Mailbox<'_>, arrivals: &[Arrival]) -> Result<Option<Arrival>, Stop> {
    let older: Vec<&Arrival> = arrivals.iter().rev().filter(|arrival| !arrival.is_new).collect();
    for batch in older.chunks(VISIBLE_BATCH) {
        if let Some(latest) = visible(mailbox, batch)?.into_iter().next() {
            return Ok(Some(latest));
        }
    }
    Ok(None)
}

fn arrived_since(db: &Database, place: &Place) -> Result<Vec<Arrival>, String> {
    db.with_conn(|conn| {
        conn.prepare(
            "SELECT m.aster_id, m.created_at, COALESCE(julianday(m.date) >= julianday(?3) - 1, 1)
             FROM message_cache m
             WHERE (m.created_at > ?1 OR (m.created_at = ?1 AND m.rowid > COALESCE(
                     (SELECT rowid FROM message_cache WHERE aster_id = ?2 AND created_at = ?1), 0)))
               AND m.folder NOT IN ('sent', 'drafts', 'trash', 'spam')
               AND NOT EXISTS (SELECT 1 FROM jmap_mailbox b WHERE b.folder_label = m.folder
                     AND b.role IN ('sent', 'drafts', 'trash', 'junk'))
             ORDER BY m.created_at, m.rowid",
        )?
        .query_map([&place.at, &place.id, &place.begun], |row| {
            Ok(Arrival { id: row.get(0)?, at: row.get(1)?, is_new: row.get(2)? })
        })?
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

    let arrivals = arrived_since(mailbox.db, &place)?;
    let new: Vec<&Arrival> = arrivals.iter().filter(|arrival| arrival.is_new).collect();
    let mut found: Vec<Arrival> = Vec::new();
    for batch in new.chunks(VISIBLE_BATCH) {
        found.extend(visible(mailbox, batch)?);
        if found.len() > limit {
            break;
        }
    }
    let ids: Vec<String> = found.iter().take(limit).map(|arrival| arrival.id.clone()).collect();
    let (text, shown) = listed(mailbox, &ids)?;
    let last = shown.checked_sub(1).and_then(|last| found.get(last));
    let covered = last.and_then(|last| arrivals.iter().position(|arrival| arrival.id == last.id));
    let older = latest_older(mailbox, &arrivals[..covered.unwrap_or(arrivals.len())])?;
    let note = older.as_ref().map_or("", |_| OLDER_MAIL);
    let Some(Arrival { id, at, .. }) = last else {
        let cursor = match older {
            Some(older) => Place { at: older.at, begun: place.begun, id: older.id }.encode(),
            None => cursor,
        };
        return Ok(Answer {
            text: format!("{now}\n{note}No new mail. To check again, call whats_new with cursor \"{cursor}\"."),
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
        text: format!("{now}\n{list}\n{note}{ending}, call whats_new with cursor \"{next}\"."),
        items: shown,
    })
}
