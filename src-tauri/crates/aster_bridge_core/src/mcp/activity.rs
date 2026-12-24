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

use super::apps::App;
use super::policy::{Action, Pace};
use crate::db::Database;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Outcome {
    Done,
    Approved,
    Declined,
    Expired,
    ReadOnly,
    AbilityOff,
    Blocked,
    Stopped,
    Failed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AnsweredIn {
    AiApp,
    Bridge,
}

impl AnsweredIn {
    fn code(self) -> &'static str {
        match self {
            AnsweredIn::AiApp => "ai_app",
            AnsweredIn::Bridge => "bridge",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Event {
    pub seq: i64,
    pub at: i64,
    pub app_id: String,
    pub app_name: String,
    pub action: String,
    pub items: i64,
    pub outcome: Outcome,
    pub answered_in: Option<String>,
}

const KEEP_SECONDS: i64 = 90 * 86_400;
const KEEP_ROWS: i64 = 20_000;
pub(super) const BURST_SECONDS: i64 = 600;
pub(super) const BURST_SENDS: i64 = 25;

impl Outcome {
    const ALL: [Outcome; 9] = [
        Outcome::Done,
        Outcome::Approved,
        Outcome::Declined,
        Outcome::Expired,
        Outcome::ReadOnly,
        Outcome::AbilityOff,
        Outcome::Blocked,
        Outcome::Stopped,
        Outcome::Failed,
    ];

    pub fn code(self) -> &'static str {
        match self {
            Outcome::Done => "done",
            Outcome::Approved => "approved",
            Outcome::Declined => "declined",
            Outcome::Expired => "expired",
            Outcome::ReadOnly => "read_only",
            Outcome::AbilityOff => "ability_off",
            Outcome::Blocked => "blocked",
            Outcome::Stopped => "stopped",
            Outcome::Failed => "failed",
        }
    }

    fn from_code(code: &str) -> Self {
        Self::ALL
            .into_iter()
            .find(|outcome| outcome.code() == code)
            .unwrap_or(Outcome::Failed)
    }
}

fn count_of(items: usize) -> i64 {
    i64::try_from(items).unwrap_or(i64::MAX)
}

pub fn record(
    db: &Database,
    app: &App,
    action: Action,
    items: usize,
    outcome: Outcome,
    now: i64,
) -> Result<(), String> {
    record_result(db, app, action, Ended { items, outcome, covers_burst: false }, None, now, db.clears())
}

#[derive(Clone, Copy)]
pub(super) struct Ended {
    pub items: usize,
    pub outcome: Outcome,
    pub covers_burst: bool,
}

pub(super) fn record_result(
    db: &Database,
    app: &App,
    action: Action,
    ended: Ended,
    answered_in: Option<AnsweredIn>,
    now: i64,
    clears: u64,
) -> Result<(), String> {
    db.with_conn(|conn| {
        if db.clears() != clears {
            return Ok(());
        }
        let tx = conn.unchecked_transaction()?;
        tx.execute(
            "INSERT INTO mcp_activity (at, app_id, app_name, action, is_change, items, outcome, answered_in, covers_burst)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                now,
                app.id,
                app.name,
                action.code(),
                action.is_change(),
                count_of(ended.items),
                ended.outcome.code(),
                answered_in.map(AnsweredIn::code),
                ended.covers_burst && ended.outcome == Outcome::Approved
            ],
        )?;
        tx.execute(
            "DELETE FROM mcp_activity WHERE at < ?1",
            [now.saturating_sub(KEEP_SECONDS)],
        )?;
        tx.execute(
            "DELETE FROM mcp_activity
             WHERE NOT (is_change = 1 AND outcome IN ('done', 'approved'))
               AND seq <= (SELECT seq FROM mcp_activity
                           WHERE NOT (is_change = 1 AND outcome IN ('done', 'approved'))
                           ORDER BY seq DESC LIMIT 1 OFFSET ?1)",
            [KEEP_ROWS],
        )?;
        tx.commit()
    })
}

pub fn since(db: &Database, at: i64, after_seq: i64, limit: usize) -> Result<Vec<Event>, String> {
    db.with_conn(|conn| {
        conn.prepare(
            "SELECT seq, at, app_id, app_name, action, items, outcome, answered_in FROM (
                 SELECT * FROM mcp_activity WHERE at >= ?1 AND seq > ?2 ORDER BY seq DESC LIMIT ?3
             ) ORDER BY seq",
        )?
        .query_map(params![at, after_seq, count_of(limit)], |row| {
            Ok(Event {
                seq: row.get(0)?,
                at: row.get(1)?,
                app_id: row.get(2)?,
                app_name: row.get(3)?,
                action: row.get(4)?,
                items: row.get(5)?,
                outcome: Outcome::from_code(&row.get::<_, String>(6)?),
                answered_in: row.get(7)?,
            })
        })?
        .collect()
    })
}

fn leaving_soon(db: &Database, app_id: &str, since: i64, until: i64) -> Result<i64, String> {
    db.with_conn(|conn| {
        conn.query_row(
            "SELECT COUNT(*) FROM mcp_scheduled
             WHERE app_id = ?1 AND due_at <= ?2 AND approved = 0 AND state IN ('waiting', 'sending')
               AND NOT EXISTS (SELECT 1 FROM mcp_activity WHERE app_id = ?1 AND covers_burst = 1 AND at > ?3)",
            params![app_id, until, since],
            |row| row.get(0),
        )
    })
}

pub fn pace(db: &Database, app_id: &str, action: Action, emails: usize, now: i64) -> Result<Pace, String> {
    if action.sends_to().is_none() {
        return Ok(Pace::Usual);
    }
    let since = now.saturating_sub(BURST_SECONDS);
    let sent: i64 = db.with_conn(|conn| {
        conn.query_row(
            "SELECT COALESCE(SUM(CASE outcome WHEN 'failed' THEN items ELSE MAX(items, 1) END), 0) FROM mcp_activity
             WHERE at > ?1 AND app_id = ?2 AND outcome IN ('done', 'approved', 'failed')
               AND action IN ('send_mail', 'schedule_mail')
               AND seq > COALESCE((SELECT MAX(seq) FROM mcp_activity WHERE app_id = ?2 AND covers_burst = 1), 0)",
            params![since, app_id],
            |row| row.get(0),
        )
    })?;
    let leaving_soon = match action {
        Action::ScheduleMail(..) => 0,
        _ => leaving_soon(db, app_id, since, now.saturating_add(BURST_SECONDS))?,
    };
    let next = i64::try_from(emails.max(1)).unwrap_or(i64::MAX);
    Ok(if sent.saturating_add(leaving_soon).saturating_add(next) > BURST_SENDS {
        Pace::Unusual
    } else {
        Pace::Usual
    })
}
