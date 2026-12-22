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
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use serde::Serialize;
use tokio::sync::{oneshot, watch, Notify};
use tokio::time::{timeout_at, Instant};

use super::gateway::Reply;
use super::text;

pub const ANSWER_WITHIN: Duration = Duration::from_secs(5 * 60);
pub const KEEP_RESULTS: Duration = Duration::from_secs(10 * 60);
pub const MOST_OPEN: usize = 20;
pub const MOST_KEPT: usize = 100;

pub type Key = [u8; 32];

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Preview {
    pub title: String,
    pub fields: Vec<(String, String)>,
    pub body: Option<String>,
    pub people: Vec<String>,
}

impl Preview {
    fn readable(&self) -> Self {
        let whole = |value: &String| text::line(value, usize::MAX);
        Self {
            title: whole(&self.title),
            fields: self.fields.iter().map(|(name, value)| (whole(name), whole(value))).collect(),
            body: self.body.as_deref().map(text::clean),
            people: self.people.iter().map(whole).collect(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Choice {
    Approve,
    Always,
    Decline,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Approved,
    AlwaysApproved,
    Declined,
    Expired,
    Cancelled,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Opened {
    New(String),
    Joined(String),
    TooMany,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Waiting {
    pub id: String,
    pub app_id: String,
    pub app: String,
    #[serde(flatten)]
    pub preview: Preview,
    pub seconds_left: u64,
}

struct Question {
    preview: Preview,
    until: Instant,
    verdict: oneshot::Sender<Verdict>,
}

struct Request {
    id: String,
    app_id: String,
    app: String,
    key: Key,
    question: Option<Question>,
    finished: Option<(Reply, Instant)>,
}

struct Sent {
    app_id: String,
    key: Key,
    at: Instant,
}

#[derive(Default)]
struct State {
    requests: Vec<Request>,
    sent: Vec<Sent>,
}

impl State {
    fn forget_old(&mut self) {
        let is_recent = |at: &Instant| at.elapsed() <= KEEP_RESULTS;
        self.requests
            .retain(|one| one.finished.as_ref().is_none_or(|(_, at)| is_recent(at)));
        self.sent.retain(|one| is_recent(&one.at));
    }

    fn forget_beyond_the_latest(&mut self, app_id: &str) {
        let is_kept = |one: &Request| one.app_id == app_id && one.finished.is_some();
        while self.requests.iter().filter(|one| is_kept(one)).count() > MOST_KEPT {
            let oldest = self
                .requests
                .iter()
                .enumerate()
                .filter(|(_, one)| is_kept(one))
                .min_by_key(|(_, one)| one.finished.as_ref().map(|(_, at)| *at));
            let Some((oldest, _)) = oldest else { return };
            self.requests.remove(oldest);
        }
    }

    fn find(&mut self, id: &str) -> Option<&mut Request> {
        self.requests.iter_mut().find(|one| one.id == id)
    }

    fn new_id(&self) -> String {
        loop {
            let id = format!("{:08x}", rand::random::<u32>());
            if self.requests.iter().all(|one| one.id != id) {
                return id;
            }
        }
    }
}

#[derive(Default)]
pub struct Requests {
    state: Mutex<State>,
    finished: Notify,
    changes: watch::Sender<()>,
}

impl Requests {
    fn state(&self) -> MutexGuard<'_, State> {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.forget_old();
        state
    }

    pub fn changes(&self) -> watch::Receiver<()> {
        self.changes.subscribe()
    }

    pub fn open(&self, app_id: &str, app: &str, key: Key) -> Opened {
        let mut state = self.state();
        let mut open = state
            .requests
            .iter()
            .filter(|one| one.app_id == app_id && one.finished.is_none());
        if let Some(same) = open.clone().find(|one| one.key == key) {
            return Opened::Joined(same.id.clone());
        }
        if open.nth(MOST_OPEN - 1).is_some() {
            return Opened::TooMany;
        }
        let id = state.new_id();
        state.requests.push(Request {
            id: id.clone(),
            app_id: app_id.to_string(),
            app: app.to_string(),
            key,
            question: None,
            finished: None,
        });
        Opened::New(id)
    }

    pub async fn ask(&self, id: &str, preview: Preview) -> Verdict {
        let verdict = self.wait_for_answer(id, preview).await;
        self.changes.send_replace(());
        verdict
    }

    async fn wait_for_answer(&self, id: &str, preview: Preview) -> Verdict {
        let (verdict, mut answer) = oneshot::channel();
        let until = Instant::now() + ANSWER_WITHIN;
        match self.state().find(id) {
            Some(request) => {
                request.question = Some(Question {
                    preview,
                    until,
                    verdict,
                })
            }
            None => return Verdict::Cancelled,
        }
        self.changes.send_replace(());
        if let Ok(answered) = timeout_at(until, &mut answer).await {
            return answered.unwrap_or(Verdict::Cancelled);
        }
        let unanswered = self.state().find(id).and_then(|one| one.question.take());
        match unanswered {
            Some(_) => Verdict::Expired,
            None => answer.try_recv().unwrap_or(Verdict::Cancelled),
        }
    }

    pub fn waiting(&self) -> Vec<Waiting> {
        let now = Instant::now();
        self.state()
            .requests
            .iter()
            .filter_map(|one| {
                let question = one.question.as_ref()?;
                (question.until > now && !question.verdict.is_closed()).then(|| Waiting {
                    id: one.id.clone(),
                    app_id: one.app_id.clone(),
                    app: one.app.clone(),
                    preview: question.preview.readable(),
                    seconds_left: (question.until - now).as_secs(),
                })
            })
            .collect()
    }

    pub fn answer(&self, id: &str, choice: Choice) -> bool {
        let mut state = self.state();
        let Some(request) = state.find(id) else {
            return false;
        };
        let is_open = |question: &mut Question| question.until > Instant::now();
        let Some(question) = request.question.take_if(is_open) else {
            return false;
        };
        let verdict = match choice {
            Choice::Approve => Verdict::Approved,
            Choice::Always => Verdict::AlwaysApproved,
            Choice::Decline => Verdict::Declined,
        };
        let answered = question.verdict.send(verdict).is_ok();
        self.changes.send_replace(());
        answered
    }

    pub fn cancel(&self, is_cancelled: impl Fn(&str) -> bool) {
        for request in &mut self.state().requests {
            if is_cancelled(&request.app_id) {
                if let Some(question) = request.question.take() {
                    let _ = question.verdict.send(Verdict::Cancelled);
                    self.changes.send_replace(());
                }
            }
        }
    }

    pub fn finish(&self, id: &str, reply: Reply) {
        let mut state = self.state();
        if let Some(request) = state.find(id) {
            if request.question.take().is_some() {
                self.changes.send_replace(());
            }
            request.finished = Some((reply, Instant::now()));
            let app_id = request.app_id.clone();
            state.forget_beyond_the_latest(&app_id);
        }
        drop(state);
        self.finished.notify_waiters();
    }

    pub async fn result(&self, app_id: &str, id: &str, wait: Duration) -> Option<Option<Reply>> {
        let until = Instant::now() + wait;
        loop {
            let finished = self.finished.notified();
            tokio::pin!(finished);
            finished.as_mut().enable();
            let reply = self
                .state()
                .find(id)
                .filter(|one| one.app_id == app_id)
                .map(|one| one.finished.as_ref().map(|(reply, _)| reply.clone()))?;
            if reply.is_some() || timeout_at(until, finished).await.is_err() {
                return Some(reply);
            }
        }
    }

    pub fn note_sent(&self, app_id: &str, key: Key) {
        self.state().sent.push(Sent {
            app_id: app_id.to_string(),
            key,
            at: Instant::now(),
        });
    }

    pub fn sent_lately(&self, app_id: &str, key: Key) -> bool {
        self.state()
            .sent
            .iter()
            .any(|one| one.app_id == app_id && one.key == key)
    }
}
