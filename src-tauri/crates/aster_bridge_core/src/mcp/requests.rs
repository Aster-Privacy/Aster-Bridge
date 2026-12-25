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

use serde::{Deserialize, Serialize};
use tokio::sync::{oneshot, watch, Notify};
use tokio::time::{timeout_at, Instant};

use super::activity::AnsweredIn;
use super::asking::{self, Asked, Taken};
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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Choice {
    Approve,
    Always,
    Decline,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Progress {
    Finished(Reply),
    Asked(Asked),
    Open,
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
    pub in_app: bool,
}

struct Question {
    preview: Preview,
    asked: Option<Asked>,
    until: Instant,
    verdict: oneshot::Sender<Verdict>,
}

struct Request {
    id: String,
    app_id: String,
    app: String,
    key: Key,
    in_app: bool,
    answered_in: Option<AnsweredIn>,
    question: Option<Question>,
    finished: Option<(Reply, Instant)>,
}

impl Request {
    fn reply(&self) -> Option<Reply> {
        self.finished.as_ref().map(|(reply, _)| reply.clone())
    }

    fn question_for(&self, preview: &Preview) -> Option<Asked> {
        let always = !preview.people.is_empty();
        Some(Asked {
            id: self.id.clone(),
            code: asking::new_code(),
            message: asking::message(&self.app, &preview.readable())?,
            always,
        })
    }
}

struct Sent {
    app_id: String,
    key: Key,
    left: Option<String>,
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
            in_app: false,
            answered_in: None,
            question: None,
            finished: None,
        });
        Opened::New(id)
    }

    pub fn ask_in_app(&self, id: &str) {
        if let Some(request) = self.state().find(id) {
            request.in_app = true;
        }
    }

    pub fn ask_in_bridge(&self, id: &str) {
        if let Some(request) = self.state().find(id) {
            request.in_app = false;
        }
        self.changes.send_replace(());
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
                let asked = request.in_app.then(|| request.question_for(&preview)).flatten();
                request.in_app = asked.is_some();
                request.question = Some(Question {
                    preview,
                    asked,
                    until,
                    verdict,
                })
            }
            None => return Verdict::Cancelled,
        }
        self.changes.send_replace(());
        self.finished.notify_waiters();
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
                    in_app: one.in_app,
                })
            })
            .collect()
    }

    pub fn answer(&self, id: &str, choice: Choice) -> bool {
        let mut state = self.state();
        state.find(id).is_some_and(|request| self.settle(request, choice, AnsweredIn::Bridge))
    }

    fn settle(&self, request: &mut Request, choice: Choice, place: AnsweredIn) -> bool {
        let is_open = |question: &mut Question| question.until > Instant::now();
        let Some(question) = request.question.take_if(is_open) else {
            return false;
        };
        let verdict = match choice {
            Choice::Approve => Verdict::Approved,
            Choice::Always => Verdict::AlwaysApproved,
            Choice::Decline => Verdict::Declined,
        };
        request.answered_in = Some(place);
        let answered = question.verdict.send(verdict).is_ok();
        self.changes.send_replace(());
        answered
    }

    pub fn answer_in_app(&self, app_id: &str, id: &str, key: Key, code: &str, choice: Choice) -> Taken {
        let mut state = self.state();
        let Some(request) = state.find(id).filter(|one| one.app_id == app_id && one.key == key && one.in_app) else {
            return Taken::Refused;
        };
        let Some(question) = request.question.as_ref() else {
            return Taken::TooLate;
        };
        let Some(asked) = question.asked.as_ref().filter(|asked| asked.code == code) else {
            return Taken::Refused;
        };
        let choice = match choice {
            Choice::Always if !asked.always => Choice::Decline,
            choice => choice,
        };
        match self.settle(request, choice, AnsweredIn::AiApp) {
            true => Taken::Now,
            false => Taken::TooLate,
        }
    }

    pub fn answered_in(&self, id: &str) -> Option<AnsweredIn> {
        self.state().find(id)?.answered_in
    }

    pub fn hand_back(&self, app_id: &str, id: &str, code: &str) -> Taken {
        let is_asked = self.state().find(id).filter(|one| one.app_id == app_id && one.in_app).is_some_and(|one| {
            let asked = one.question.as_ref().and_then(|question| question.asked.as_ref());
            asked.is_some_and(|asked| asked.code == code)
        });
        if !is_asked {
            return Taken::Refused;
        }
        self.ask_in_bridge(id);
        Taken::Now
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
        self.watch(app_id, id, wait, Request::reply).await
    }

    pub async fn progress(&self, app_id: &str, id: &str, wait: Duration) -> Option<Progress> {
        let news = |one: &Request| {
            let asked = || {
                let question = one.question.as_ref().filter(|question| question.until > Instant::now())?;
                question.asked.clone().filter(|_| one.in_app).map(Progress::Asked)
            };
            one.reply().map(Progress::Finished).or_else(asked)
        };
        let news = self.watch(app_id, id, wait, news).await?;
        Some(news.unwrap_or(Progress::Open))
    }

    async fn watch<T>(
        &self,
        app_id: &str,
        id: &str,
        wait: Duration,
        look: impl Fn(&Request) -> Option<T>,
    ) -> Option<Option<T>> {
        let until = Instant::now() + wait;
        loop {
            let finished = self.finished.notified();
            tokio::pin!(finished);
            finished.as_mut().enable();
            let found = self
                .state()
                .find(id)
                .filter(|one| one.app_id == app_id)
                .map(|one| look(one))?;
            if found.is_some() || timeout_at(until, finished).await.is_err() {
                return Some(found);
            }
        }
    }

    pub fn note_sent(&self, app_id: &str, key: Key, left: Option<String>) {
        self.state().sent.push(Sent {
            app_id: app_id.to_string(),
            key,
            left,
            at: Instant::now(),
        });
    }

    pub fn sent_lately(&self, app_id: &str, key: Key) -> Option<Option<String>> {
        self.state()
            .sent
            .iter()
            .rev()
            .find(|one| one.app_id == app_id && one.key == key)
            .map(|one| one.left.clone())
    }
}
