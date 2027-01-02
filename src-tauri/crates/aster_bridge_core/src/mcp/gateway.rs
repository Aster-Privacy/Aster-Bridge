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
use std::borrow::Cow;
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tokio::sync::{watch, Mutex, Semaphore};
use tokio::time::Instant;

use super::activity::{self, Ended, Outcome};
use super::apps::{self, App, Entry};
use super::aliases::{self, Alias};
use super::args::Args;
use super::asking::{Answered, Said, Taken};
use super::blocks::{self, Block, BlockSet};
use super::calendar::{self, Diary};
use super::changes::{self, Desk, Job, Plan, Prepare};
use super::compose;
use super::contacts;
use super::mail::{self, Answer, Mailbox, Stop};
use super::manage;
use super::news;
use super::people::{self, Own};
use super::places;
use super::policy::{decide, Action, AliasEffect, AskReason, BlockEffect, Decision, Edit, MailContent, Pace, Recipients, RefuseReason, RuleEffect};
use super::requests::{Choice, Key, Opened, Progress, Requests, Verdict, Waiting};
use super::rules;
use super::scheduled;
use super::senders::{self, SenderBlocks};
use super::text;
use super::unsubscribe;
use super::vacation::{self, Reply as VacationReply};
use crate::auth::session::{refresh_send_identities_if_older_than, Session};
use crate::calendar::codec_ics::IcsCodec;
use crate::calendar::store::CalendarStore;
use crate::dav::store::{ContactEntry, ContactsStore};
use crate::db::Database;
use crate::jmap::state::JmapContext;
use crate::runtime::StopReason;
use crate::shutdown::ConnectionShutdown;
use crate::sync::poller::on_demand;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Reply {
    pub text: String,
    pub failed: bool,
}

impl Reply {
    pub(crate) fn failure(text: impl Into<String>) -> Self {
        Reply {
            text: text.into(),
            failed: true,
        }
    }

    pub(crate) fn not_connected() -> Self {
        Self::failure(
            "This app isn't connected to Aster Bridge. To connect it, run: aster-bridge mcp connect",
        )
    }

    pub(crate) fn not_running() -> Self {
        Self::failure(
            "Aster Bridge isn't running. Ask the user to open Aster Bridge, and then try again.",
        )
    }

    pub(crate) fn signed_out() -> Self {
        Self::failure("Aster Bridge is signed out. Ask the user to sign in to Aster Bridge again.")
    }

    pub(crate) fn trouble(error: &str) -> Self {
        tracing::warn!(error, "an AI app call could not be completed");
        Self::failure("Aster Bridge couldn't finish this. Try again in a moment.")
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Tool {
    pub name: Cow<'static, str>,
    pub title: Cow<'static, str>,
    pub description: Cow<'static, str>,
    pub input: Value,
    pub read_only: bool,
    pub destructive: bool,
    pub open_world: bool,
    #[serde(default)]
    pub idempotent: bool,
}

type Read = fn(&Mailbox<'_>, Args) -> Result<Answer, Stop>;

#[derive(Clone, Copy)]
enum Run {
    Read(Read),
    News,
    Change(Prepare),
    Invite(Prepare),
}

struct Offer {
    action: Action,
    run: Run,
    tool: Tool,
}

const CHECK_REQUEST: &str = "check_request";
pub(super) const REPLY_WITHIN: Duration = Duration::from_secs(40);
const WAITS_AT_ONCE: usize = 4;
const ADDRESS_REFRESH_GAP: Duration = Duration::from_secs(10);
const LOOK_FOR_MAIL: Duration = Duration::from_millis(if cfg!(test) { 50 } else { 2_000 });

pub type SignedIn = Arc<dyn Fn() -> bool + Send + Sync>;

pub struct Gateway {
    ctx: Arc<JmapContext>,
    contacts: ContactsStore,
    calendar: CalendarStore,
    stopped: watch::Receiver<Option<StopReason>>,
    is_signed_in: SignedIn,
    clears: u64,
    shutdown: ConnectionShutdown,
    requests: Requests,
    turns: Mutex<()>,
    waits: Semaphore,
    downloads: Option<PathBuf>,
}

#[derive(Clone, Copy)]
struct Clock {
    at: i64,
    since: Instant,
}

impl Clock {
    fn now(self) -> i64 {
        self.at + self.since.elapsed().as_secs() as i64
    }
}

struct News {
    app_id: String,
    token: zeroize::Zeroizing<String>,
    args: Value,
    clock: Clock,
}

impl News {
    fn look(&self, db: &Database, seen: i64, is_last: bool) -> Result<Result<Reply, i64>, Reply> {
        let app = admitted(apps::recognize(db, &self.app_id, &self.token))?;
        let newest = news::newest(db).map_err(|error| Reply::trouble(&error))?;
        if !is_last && newest == seen && refusal(&app, Action::WhatsNew).is_none() {
            return Ok(Err(newest));
        }
        let (reply, items, outcome) = read(db, &app, Action::WhatsNew, news::whats_new, self.args.clone());
        if !is_last && items == 0 && outcome == Outcome::Done {
            return Ok(Err(newest));
        }
        note(db, &app, Action::WhatsNew, items, outcome, self.clock.now())?;
        Ok(Ok(reply))
    }
}

enum Step {
    Done(Reply),
    Wait(News, i64),
    Change(Change),
    Check { app_id: String, id: String },
}

struct Change {
    app: App,
    action: Action,
    prepare: Prepare,
    with_calendar: bool,
    args: Value,
    key: Key,
    clock: Clock,
}

type InForce = Option<(Vec<Block>, bool)>;

enum Considered {
    Ready(App, Plan, InForce),
    Ask(App, Plan, AskReason),
}

struct Approval {
    plan: Arc<Plan>,
    always: bool,
    covers_burst: bool,
}

pub fn catalog() -> Vec<Tool> {
    offers()
        .into_iter()
        .map(|offer| offer.tool)
        .chain([check_request()])
        .collect()
}

pub fn not_waiting() -> Value {
    json!({"problem": {"code": "not_found", "text": "This request isn't waiting anymore."}})
}

impl Gateway {
    pub fn new(
        ctx: Arc<JmapContext>,
        stopped: watch::Receiver<Option<StopReason>>,
        is_signed_in: SignedIn,
        shutdown: ConnectionShutdown,
    ) -> Self {
        Gateway {
            contacts: ContactsStore::new(ctx.client.clone(), ctx.session.clone()),
            calendar: CalendarStore::new(ctx.client.clone(), ctx.session.clone(), Arc::new(IcsCodec)),
            clears: ctx.db.clears(),
            ctx,
            stopped,
            is_signed_in,
            shutdown,
            requests: Requests::default(),
            turns: Mutex::new(()),
            waits: Semaphore::new(WAITS_AT_ONCE),
            downloads: dirs::download_dir(),
        }
    }

    #[cfg(test)]
    pub(super) fn saving_in(self, downloads: PathBuf) -> Self {
        Self { downloads: Some(downloads), ..self }
    }

    #[cfg(test)]
    pub(super) fn with_calendar(self, calendar: CalendarStore) -> Self {
        Self { calendar, ..self }
    }

    pub fn waiting(&self) -> Vec<Waiting> {
        self.requests.waiting()
    }

    pub fn request_changes(&self) -> watch::Receiver<()> {
        self.requests.changes()
    }

    pub async fn owner(&self, data_dir: &Path, request: Value, now: i64) -> Result<Value, String> {
        match request["do"].as_str() {
            Some("waiting") => return Ok(json!({"waiting": self.requests.waiting()})),
            Some("answer") => return Ok(self.answer(&request)),
            _ => {}
        }
        let overview = request["do"] == "overview";
        let (db, data_dir) = (self.ctx.db.clone(), data_dir.to_path_buf());
        let (mut reply, connected) = tokio::task::spawn_blocking(move || {
            let reply = manage::handle(&db, &data_dir, request, now)?;
            let apps = if apps::turned_on(&db)? { apps::list(&db)? } else { Vec::new() };
            let connected: HashSet<String> = apps.into_iter().map(|app| app.id).collect();
            Ok::<_, String>((reply, connected))
        })
        .await
        .map_err(|error| error.to_string())??;
        self.requests.cancel(|app_id| !connected.contains(app_id));
        if overview {
            reply["waiting"] = json!(self.requests.waiting().len());
        }
        Ok(reply)
    }

    fn answer(&self, request: &Value) -> Value {
        let choice = match (request["yes"].as_bool(), request["always"].as_bool()) {
            (Some(true), Some(true)) => Choice::Always,
            (Some(true), _) => Choice::Approve,
            _ => Choice::Decline,
        };
        let id = request["id"].as_str().unwrap_or_default();
        if self.requests.answer(id, choice) {
            return json!({"answered": true});
        }
        not_waiting()
    }

    pub async fn tools(&self, app_id: &str, token: &str, now: i64) -> Result<Vec<Tool>, Reply> {
        self.tools_for(app_id, token, Some(now)).await
    }

    pub async fn peek(&self, app_id: &str, token: &str) -> Result<Vec<Tool>, Reply> {
        self.tools_for(app_id, token, None).await
    }

    async fn tools_for(&self, app_id: &str, token: &str, used_at: Option<i64>) -> Result<Vec<Tool>, Reply> {
        let (app_id, token) = (
            app_id.to_string(),
            zeroize::Zeroizing::new(token.to_string()),
        );
        self.with_db(move |db| {
            let app = admitted(match used_at {
                Some(now) => apps::authenticate(db, &app_id, &token, now),
                None => apps::recognize(db, &app_id, &token),
            })?;
            let offered: Vec<Offer> = offers()
                .into_iter()
                .filter(|offer| refusal(&app, offer.action).is_none())
                .filter(|offer| !matches!(offer.run, Run::Invite(_)) || refusal(&app, Action::ReadCalendar).is_none())
                .collect();
            let changes = offered.iter().any(|offer| matches!(offer.run, Run::Change(_) | Run::Invite(_)));
            Ok(offered
                .into_iter()
                .map(|offer| offer.tool)
                .chain(changes.then(check_request))
                .collect())
        })
        .await
    }

    pub async fn call(
        self: &Arc<Self>,
        app_id: &str,
        token: &str,
        tool: &str,
        args: Value,
        now: i64,
    ) -> Reply {
        match self.talk(app_id, token, tool, args, false, now).await {
            Said::Done(reply) | Said::Waiting(reply) => reply,
            Said::Asks(asked) => self.wait_for(app_id, &asked.id).await,
        }
    }

    pub async fn talk(
        self: &Arc<Self>,
        app_id: &str,
        token: &str,
        tool: &str,
        args: Value,
        in_app: bool,
        now: i64,
    ) -> Said {
        let clock = Clock {
            at: now,
            since: Instant::now(),
        };
        let (app_id, token) = (
            app_id.to_string(),
            zeroize::Zeroizing::new(token.to_string()),
        );
        let tool = tool.to_string();
        let step = self
            .with_db(move |db| {
                let app = admit(db, &app_id, &token, now)?;
                if tool == CHECK_REQUEST {
                    let id = request_id(args).map_err(Reply::failure)?;
                    return Ok(Step::Check { app_id: app.id, id });
                }
                let offer = offers()
                    .into_iter()
                    .find(|offer| offer.tool.name == tool)
                    .ok_or_else(|| {
                        Reply::failure(format!("There is no tool named \"{}\".", text::line(&tool, 60)))
                    })?;
                let action = offer.action;
                match offer.run {
                    Run::Read(run) => {
                        let (reply, items, outcome) = read(db, &app, action, run, args);
                        note(db, &app, action, items, outcome, now)?;
                        Ok(Step::Done(reply))
                    }
                    Run::News => {
                        let news = News { app_id, token, args, clock };
                        let is_last = news::longest_wait(&news.args).is_zero();
                        Ok(match news.look(db, -1, is_last)? {
                            Ok(reply) => Step::Done(reply),
                            Err(newest) => Step::Wait(news, newest),
                        })
                    }
                    Run::Change(prepare) | Run::Invite(prepare) => Ok(Step::Change(Change {
                        key: key_of(&tool, &args),
                        app,
                        action,
                        prepare,
                        with_calendar: matches!(offer.run, Run::Invite(_)),
                        args,
                        clock,
                    })),
                }
            })
            .await;
        match step {
            Ok(Step::Done(reply)) | Err(reply) => Said::Done(reply),
            Ok(Step::Wait(news, newest)) => Said::Done(self.wait_for_mail(news, newest).await),
            Ok(Step::Check { app_id, id }) => Said::Done(self.wait_for(&app_id, &id).await),
            Ok(Step::Change(change)) => self.start(change, in_app).await,
        }
    }

    async fn wait_for_mail(&self, news: News, mut seen: i64) -> Reply {
        let place = self.waits.try_acquire();
        let until = match place {
            Ok(_) => news.clock.since + news::longest_wait(&news.args),
            Err(_) => Instant::now(),
        };
        let news = Arc::new(news);
        loop {
            tokio::time::sleep_until(until.min(Instant::now() + LOOK_FOR_MAIL)).await;
            let is_last = Instant::now() >= until;
            let looking = news.clone();
            match self.with_db(move |db| looking.look(db, seen, is_last)).await {
                Ok(Err(newest)) => seen = newest,
                Ok(Ok(mut reply)) => {
                    if place.is_err() && !reply.failed {
                        reply.text.push_str(
                            "\nAster Bridge is already waiting for new mail in other requests, so this one didn't wait.",
                        );
                    }
                    return reply;
                }
                Err(reply) => return reply,
            }
        }
    }

    pub async fn follow(&self, app_id: &str, token: &str, id: &str, wait: Duration, now: i64) -> Said {
        if let Err(reply) = self.check_pass(app_id, token, now).await {
            return Said::Done(reply);
        }
        match self.requests.result(app_id, id, wait.min(REPLY_WITHIN)).await {
            Some(Some(reply)) => Said::Done(reply),
            Some(None) => Said::Waiting(self.unfinished(id)),
            None => Said::Done(unknown_request(id)),
        }
    }

    pub async fn answer_in_app(
        &self,
        app_id: &str,
        token: &str,
        answer: Answered,
        now: i64,
    ) -> Result<Taken, Reply> {
        self.check_pass(app_id, token, now).await?;
        let Answered { id, code, choice, tool, arguments } = answer;
        let key = key_of(&tool, &arguments);
        Ok(self.requests.answer_in_app(app_id, &id, key, &code, choice))
    }

    pub async fn hand_back(
        &self,
        app_id: &str,
        token: &str,
        id: &str,
        code: &str,
        now: i64,
    ) -> Result<Taken, Reply> {
        self.check_pass(app_id, token, now).await?;
        Ok(self.requests.hand_back(app_id, id, code))
    }

    async fn check_pass(&self, app_id: &str, token: &str, now: i64) -> Result<(), Reply> {
        let (app_id, token) = (
            app_id.to_string(),
            zeroize::Zeroizing::new(token.to_string()),
        );
        self.with_db(move |db| admit(db, &app_id, &token, now).map(|_| ())).await
    }

    async fn start(self: &Arc<Self>, change: Change, in_app: bool) -> Said {
        let Some(held) = self.shutdown.hold() else {
            return Said::Done(Reply::not_running());
        };
        let app_id = change.app.id.clone();
        let id = match self.requests.open(&app_id, &change.app.name, change.key) {
            Opened::TooMany => {
                return Said::Done(Reply::failure(
                    "Too many requests from this app are still open. Wait for the user to answer them in Aster Bridge.",
                ))
            }
            Opened::Joined(id) => id,
            Opened::New(id) => {
                if in_app {
                    self.requests.ask_in_app(&id);
                }
                let (gateway, request) = (self.clone(), id.clone());
                tokio::spawn(async move {
                    let _held = held;
                    let work = tokio::spawn(gateway.clone().work(request.clone(), change));
                    let reply = work
                        .await
                        .unwrap_or_else(|_| Reply::trouble("the change stopped early"));
                    gateway.requests.finish(&request, reply);
                });
                id
            }
        };
        if !in_app {
            return Said::Done(self.wait_for(&app_id, &id).await);
        }
        match self.requests.progress(&app_id, &id, REPLY_WITHIN).await {
            Some(Progress::Finished(reply)) => Said::Done(reply),
            Some(Progress::Asked(asked)) => Said::Asks(asked),
            Some(Progress::Open) => {
                self.requests.ask_in_bridge(&id);
                Said::Waiting(self.unfinished(&id))
            }
            None => Said::Done(unknown_request(&id)),
        }
    }

    async fn wait_for(&self, app_id: &str, id: &str) -> Reply {
        match self.requests.result(app_id, id, REPLY_WITHIN).await {
            Some(Some(reply)) => reply,
            Some(None) => self.unfinished(id),
            None => unknown_request(id),
        }
    }

    fn unfinished(&self, id: &str) -> Reply {
        let waiting = self.requests.waiting();
        let state = match waiting.iter().find(|one| one.id == id).map(|one| one.in_app) {
            Some(true) => "This is still waiting for the user's answer, in this app or in Aster Bridge.",
            Some(false) => "This is still waiting for the user's approval in Aster Bridge.",
            None => "Aster Bridge is still working on this.",
        };
        Reply {
            text: format!(
                "{state} The request ID is {id}. To get the result, call {CHECK_REQUEST} with it. Don't start the \
                 same request again."
            ),
            failed: false,
        }
    }

    async fn work(self: Arc<Self>, id: String, change: Change) -> Reply {
        let change = Arc::new(change);
        let mut approved: Option<Approval> = None;
        loop {
            let turn = match change.action.takes_turns() {
                true => Some(self.turns.lock().await),
                false => None,
            };
            let before = approved.as_ref().map(|approval| approval.plan.clone());
            let (app, plan, reason) = match self.consider(&change, before).await {
                Ok(Considered::Ready(app, plan, blocks)) => {
                    return self.perform(&id, &change, app, plan, blocks, approved).await;
                }
                Ok(Considered::Ask(app, plan, reason)) => (app, plan, reason),
                Err(reply) => return reply,
            };
            drop(turn);
            let covers_burst = reason == AskReason::UnusualPace;
            let mut preview = plan.preview.clone();
            if covers_burst {
                let why = format!(
                    "Many emails in a short time. A yes also covers the next {}.",
                    activity::BURST_SENDS
                );
                preview.fields.push(("Why".to_string(), why));
            }
            let mut stopped = self.stopped.clone();
            let verdict = tokio::select! {
                verdict = self.requests.ask(&id, preview) => verdict,
                _ = async { stopped.wait_for(Option::is_some).await.map(|_| ()) } => Verdict::Cancelled,
            };
            let (reply, outcome) = match verdict {
                Verdict::Approved | Verdict::AlwaysApproved => {
                    approved = Some(Approval {
                        plan: Arc::new(plan),
                        always: verdict == Verdict::AlwaysApproved,
                        covers_burst,
                    });
                    continue;
                }
                Verdict::Declined => (
                    Reply::failure("The user said no, so nothing was done."),
                    Outcome::Declined,
                ),
                Verdict::Expired => (
                    Reply::failure(
                        "Nobody answered within 5 minutes, so nothing was done. Ask the user before you try again.",
                    ),
                    Outcome::Expired,
                ),
                Verdict::Cancelled => (
                    self.ensure_running().err().unwrap_or_else(canceled),
                    Outcome::Stopped,
                ),
            };
            let ended = Ended { items: plan.items, outcome, covers_burst: false };
            self.note_after(&id, app, plan.action, ended, change.clock).await;
            return reply;
        }
    }

    async fn own_for(&self, change: &Change) -> Own {
        let own = self.own().await;
        let written = change.args.get("from").and_then(Value::as_str).unwrap_or_default();
        let Ok(address) = compose::address(written) else {
            return own;
        };
        if changes::own_address(&own, &address).is_some() {
            return own;
        }
        refresh_send_identities_if_older_than(&self.ctx.session, &self.ctx.client, ADDRESS_REFRESH_GAP).await;
        self.own().await
    }

    async fn consider(
        &self,
        change: &Arc<Change>,
        approved: Option<Arc<Plan>>,
    ) -> Result<Considered, Reply> {
        let own = self.own_for(change).await;
        self.fetch_invitation(change).await?;
        let contacts = self.contacts_for(change, approved.is_some()).await;
        let diary = self.calendar_for(change, approved.is_some()).await;
        let rules = self.rules_for(change).await;
        let aliases = self.aliases_for(change).await;
        let sender_blocks = self.sender_blocks_for(change).await;
        let vacation = self.vacation_for(change).await;
        let sent_lately = self.requests.sent_lately(&change.app.id, change.key);
        let change = change.clone();
        let downloads = self.downloads.clone();
        self.with_db(move |db| {
            let trouble = |error: String| Reply::trouble(&error);
            let now = change.clock.now();
            let app = match apps::turned_on(db).map_err(trouble)? {
                true => apps::list(db).map_err(trouble)?,
                false => Vec::new(),
            }
            .into_iter()
            .find(|app| app.id == change.app.id)
            .ok_or_else(canceled)?;
            let refuse = |reply: Reply, items: usize, outcome: Outcome| {
                match note(db, &app, change.action, items, outcome, now) {
                    Ok(()) => reply,
                    Err(trouble) => trouble,
                }
            };
            let calendar = change.with_calendar.then(|| refusal(&app, Action::ReadCalendar)).flatten();
            if let Some((reply, outcome)) = refusal(&app, change.action).or(calendar) {
                return Err(refuse(reply, 0, outcome));
            }
            let already_sent = || {
                let reply = Reply::failure(match change.action {
                    Action::Unsubscribe => {
                        "The user already unsubscribed from this email a moment ago, so nothing was sent again."
                    }
                    _ => "This exact email was already sent a moment ago, so it wasn't sent again.",
                });
                refuse(reply, 0, Outcome::Failed)
            };
            if sent_lately.is_some() && !change.with_calendar {
                return Err(already_sent());
            }
            let considered_under = in_force(db);
            let prepared = Args::new(change.args.clone())
                .map_err(Stop::Explain)
                .and_then(|args| {
                    let blocks = BlockSet::load(db, &app.id)?;
                    let vacation = vacation.map_err(Stop::Explain)?;
                    let desk = Desk {
                        mailbox: Mailbox::open(db, &blocks),
                        blocks: &blocks,
                        contacts: &contacts.map_err(Stop::Explain)?,
                        calendar: &diary.map_err(Stop::Explain)?,
                        rules: &rules.map_err(Stop::Explain)?,
                        aliases: &aliases.map_err(Stop::Explain)?,
                        sender_blocks: &sender_blocks.map_err(Stop::Explain)?,
                        vacation: vacation.as_ref(),
                        now,
                        db,
                        app_id: &app.id,
                        own: &own,
                        downloads: downloads.as_deref(),
                    };
                    (change.prepare)(&desk, args)
                });
            let has_changed = |plan: &Plan| match (&plan.job, &sent_lately) {
                (Job::Invite(mailing), Some(left)) => mailing.version_before() != *left,
                _ => false,
            };
            if sent_lately.is_some() && !prepared.as_ref().is_ok_and(has_changed) {
                return Err(already_sent());
            }
            let plan = match prepared {
                Ok(mut plan) => {
                    if !plan.action.can_be_always_allowed() {
                        plan.preview.people.clear();
                    }
                    plan
                }
                Err(stop) => {
                    let (reply, items, outcome) = stopped_by(stop);
                    return Err(refuse(reply, items, outcome));
                }
            };
            if let Some(approved) = approved {
                if plan.is_same_as(&approved) {
                    return Ok(Considered::Ready(app, plan, considered_under));
                }
                let reply = Reply::failure(
                    "This changed while the user was deciding, so nothing was done. Try again to ask about \
                     the new version.",
                );
                return Err(refuse(reply, 0, Outcome::Failed));
            }
            let mut pace = activity::pace(db, &app.id, plan.action, plan.items, now).map_err(trouble)?;
            if let (Pace::Usual, Job::Schedule(booking)) = (pace, &plan.job) {
                pace = booking.pace(db).map_err(trouble)?;
            }
            match decide(&app.access, plan.action, pace) {
                Decision::Allow => Ok(Considered::Ready(app, plan, considered_under)),
                Decision::Ask(reason) => Ok(Considered::Ask(app, plan, reason)),
                Decision::Refuse(reason) => {
                    let (reply, outcome) = refused(reason);
                    Err(refuse(reply, 0, outcome))
                }
            }
        })
        .await
    }

    async fn fetch_invitation(&self, change: &Change) -> Result<(), Reply> {
        let Some(id) = change.args["message_id"].as_str().filter(|_| change.with_calendar) else {
            return Ok(());
        };
        if refusal(&change.app, change.action).is_some() || refusal(&change.app, Action::ReadCalendar).is_some() {
            return Ok(());
        }
        let (app_id, wanted) = (change.app.id.clone(), id.to_string());
        let is_shown = self
            .with_db(move |db| {
                let blocks = BlockSet::load(db, &app_id).map_err(|error| Reply::trouble(&error))?;
                let is_shown = Mailbox::open(db, &blocks).message(&wanted).is_ok();
                Ok(is_shown)
            })
            .await?;
        if is_shown {
            let ctx = &self.ctx;
            on_demand::ensure_attachments(&ctx.db, &ctx.client, &ctx.session, id, Some(&ctx.broadcaster)).await;
        }
        Ok(())
    }

    async fn contacts_for(
        &self,
        change: &Change,
        decided: bool,
    ) -> Result<Vec<ContactEntry>, String> {
        let needed = matches!(
            change.action,
            Action::ReadContacts
                | Action::ChangeContact(_)
                | Action::DeleteContact
                | Action::BlockSender(_)
        );
        if !needed || refusal(&change.app, change.action).is_some() {
            return Ok(Vec::new());
        }
        if decided {
            self.contacts.invalidate().await;
        }
        self.contacts.list().await.map_err(|error| {
            tracing::warn!("loading the contacts for an AI app failed: {error}");
            "Aster couldn't load the contacts. Try again in a moment.".to_string()
        })
    }

    async fn rules_for(&self, change: &Change) -> Result<Vec<Value>, String> {
        let needed = matches!(
            change.action,
            Action::ReadRules | Action::ChangeRule(_) | Action::DeleteRule
        );
        if !needed || refusal(&change.app, change.action).is_some() {
            return Ok(Vec::new());
        }
        rules::load(&self.ctx).await.map_err(|error| {
            tracing::warn!("loading the mail rules for an AI app failed: {error}");
            "Aster couldn't load the mail rules. Try again in a moment.".to_string()
        })
    }

    async fn aliases_for(&self, change: &Change) -> Result<Vec<Alias>, String> {
        let needed = matches!(
            change.action,
            Action::ReadAliases | Action::ChangeAlias(_) | Action::DeleteAlias
        );
        if !needed || refusal(&change.app, change.action).is_some() {
            return Ok(Vec::new());
        }
        aliases::load(&self.ctx).await.map_err(|error| {
            tracing::warn!("loading the aliases for an AI app failed: {error}");
            "Aster couldn't load the aliases. Try again in a moment.".to_string()
        })
    }

    async fn sender_blocks_for(&self, change: &Change) -> Result<SenderBlocks, String> {
        let needed = matches!(change.action, Action::BlockSender(_) | Action::UnblockSender);
        if !needed || refusal(&change.app, change.action).is_some() {
            return Ok(SenderBlocks::default());
        }
        senders::load(&self.ctx).await.map_err(|error| {
            tracing::warn!("loading the blocked senders for an AI app failed: {error}");
            "Aster couldn't load the blocked senders. Nothing changed. Try again in a moment.".to_string()
        })
    }

    async fn vacation_for(&self, change: &Change) -> Result<Option<VacationReply>, String> {
        let needed = matches!(
            change.action,
            Action::ReadVacation | Action::SetVacation | Action::StopVacation
        );
        if !needed || refusal(&change.app, change.action).is_some() {
            return Ok(None);
        }
        vacation::load(&self.ctx).await.map_err(|error| {
            tracing::warn!("loading the vacation reply for an AI app failed: {error}");
            "Aster couldn't load the vacation reply. Try again in a moment.".to_string()
        })
    }

    async fn calendar_for(&self, change: &Change, decided: bool) -> Result<Diary, String> {
        let needed = matches!(
            change.action,
            Action::ReadCalendar
                | Action::ChangeEvent(_)
                | Action::TrashEvent
                | Action::ChangeTask(_)
                | Action::TrashTask
        ) || change.with_calendar;
        if !needed || refusal(&change.app, change.action).is_some() {
            return Ok(Diary::default());
        }
        if decided {
            self.calendar.mark_stale().await;
        }
        Diary::load(&self.calendar).await
    }

    async fn perform(
        &self,
        id: &str,
        change: &Change,
        app: App,
        mut plan: Plan,
        blocks: InForce,
        approved: Option<Approval>,
    ) -> Reply {
        let needs_automatic = approved.is_none() && plan.action.sends_to().is_some();
        match &mut plan.job {
            Job::Schedule(booking) => {
                booking.approved = approved.is_some();
                booking.covers_burst = approved.as_ref().is_some_and(|approval| approval.covers_burst);
            }
            Job::Send { needs_automatic: needs, .. } => *needs = needs_automatic,
            Job::Invite(mailing) => mailing.needs_automatic = needs_automatic,
            _ => {}
        }
        if let Err(reply) = self.ensure_running() {
            return reply;
        }
        let sign_in_ended = AtomicBool::new(false);
        let is_approved = approved.is_some();
        let may_go_on = || {
            if !(self.is_signed_in)() {
                sign_in_ended.store(true, Ordering::SeqCst);
            }
            self.ensure_running().is_ok()
                && still_allows(&self.ctx.db, &app.id, plan.action, is_approved)
                && (!change.with_calendar || still_allows(&self.ctx.db, &app.id, Action::ReadCalendar, is_approved))
                && blocks.is_some()
                && in_force(&self.ctx.db) == blocks
        };
        let done = changes::carry_out(&self.ctx, &self.contacts, &self.calendar, &plan, &may_go_on).await;
        let (mut reply, items, outcome) = match done {
            Ok(answer) => {
                if matches!(plan.action, Action::SendMail(..) | Action::Unsubscribe) {
                    let left = match &plan.job {
                        Job::Invite(mailing) => mailing.version_after(&self.calendar).await,
                        _ => None,
                    };
                    self.requests.note_sent(&app.id, change.key, left);
                }
                if let Some(approval) = approved.as_ref().filter(|approval| approval.always) {
                    self.allow_always(&app, &approval.plan, change.clock.now()).await;
                }
                let outcome = if approved.is_some() { Outcome::Approved } else { Outcome::Done };
                let reply = Reply {
                    text: answer.text,
                    failed: false,
                };
                (reply, answer.items, outcome)
            }
            Err(stop) => {
                let (reply, sent, outcome) = stopped_by(stop);
                let items = if plan.action.sends_to().is_some() { sent } else { plan.items };
                (reply, items, outcome)
            }
        };
        if sign_in_ended.load(Ordering::SeqCst) {
            let ending = Reply::signed_out().text;
            reply.text = match reply.text == changes::ACCESS_ENDED {
                true => ending,
                false => format!("{}\n{ending}", reply.text),
            };
        }
        let covers_burst = approved.is_some_and(|approval| approval.covers_burst);
        self.note_after(id, app, plan.action, Ended { items, outcome, covers_burst }, change.clock).await;
        reply
    }

    async fn allow_always(&self, app: &App, plan: &Plan, now: i64) {
        let (app_id, people) = (app.id.clone(), plan.preview.people.clone());
        if people.is_empty() {
            return;
        }
        let saved = self
            .with_db(move |db| {
                people::allow_always(db, &app_id, &people, now).map_err(|error| Reply::trouble(&error))
            })
            .await;
        if saved.is_err() {
            tracing::warn!("couldn't save the people an AI app may always email");
        }
    }

    async fn own(&self) -> Own {
        own_of(&self.ctx).await
    }

    async fn note_after(
        &self,
        id: &str,
        app: App,
        action: Action,
        ended: Ended,
        clock: Clock,
    ) {
        let answered_in = self.requests.answered_in(id);
        let db = self.ctx.db.clone();
        let clears = self.clears;
        let noted = tokio::task::spawn_blocking(move || {
            activity::record_result(&db, &app, action, ended, answered_in, clock.now(), clears)
        })
        .await
        .unwrap_or_else(|error| Err(error.to_string()));
        if let Err(error) = noted {
            tracing::warn!(error, "an AI app change could not be added to the activity log");
        }
    }

    async fn with_db<T: Send + 'static>(
        &self,
        work: impl FnOnce(&Database) -> Result<T, Reply> + Send + 'static,
    ) -> Result<T, Reply> {
        self.ensure_running()?;
        let held = self.shutdown.hold().ok_or_else(Reply::not_running)?;
        let db = self.ctx.db.clone();
        let result = tokio::task::spawn_blocking(move || {
            let _held = held;
            work(&db)
        })
        .await
        .unwrap_or_else(|_| Err(Reply::trouble("the call stopped early")));
        self.ensure_running()?;
        result
    }

    fn ensure_running(&self) -> Result<(), Reply> {
        if self.stopped.borrow().is_some() {
            return Err(Reply::not_running());
        }
        match (self.is_signed_in)() {
            true => Ok(()),
            false => Err(Reply::signed_out()),
        }
    }
}

fn canceled() -> Reply {
    Reply::failure("This request was canceled in Aster Bridge, so nothing was done.")
}

fn key_of(tool: &str, args: &Value) -> Key {
    Sha256::digest(json!([tool, args]).to_string()).into()
}

fn unknown_request(id: &str) -> Reply {
    Reply::failure(format!("There is no request with the ID \"{}\".", text::line(id, 60)))
}

fn request_id(args: Value) -> Result<String, String> {
    let mut args = Args::new(args)?;
    let id = args.required("request_id")?;
    args.finish()?;
    Ok(id)
}

fn note(
    db: &Database,
    app: &App,
    action: Action,
    items: usize,
    outcome: Outcome,
    now: i64,
) -> Result<(), Reply> {
    activity::record(db, app, action, items, outcome, now).map_err(|error| Reply::trouble(&error))
}

fn refused(reason: RefuseReason) -> (Reply, Outcome) {
    match reason {
        RefuseReason::ReadOnly => (
            Reply::failure("This app can only read. You can change that in Aster Bridge."),
            Outcome::ReadOnly,
        ),
        RefuseReason::AbilityOff => (
            Reply::failure("This ability is off for this app. You can turn it on in Aster Bridge."),
            Outcome::AbilityOff,
        ),
    }
}

fn refusal(app: &App, action: Action) -> Option<(Reply, Outcome)> {
    match decide(&app.access, action, Pace::Usual) {
        Decision::Refuse(reason) => Some(refused(reason)),
        Decision::Allow | Decision::Ask(_) => None,
    }
}

fn stopped_by(stop: Stop) -> (Reply, usize, Outcome) {
    match stop {
        Stop::Explain(text) => (Reply::failure(text), 0, Outcome::Failed),
        Stop::CutShort { text, sent } => (Reply::failure(text), sent, Outcome::Failed),
        Stop::Blocked(text) => (Reply::failure(text), 1, Outcome::Blocked),
        Stop::Broken(error) => (Reply::trouble(&error), 0, Outcome::Failed),
    }
}

fn admit(db: &Database, app_id: &str, token: &str, now: i64) -> Result<App, Reply> {
    admitted(apps::authenticate(db, app_id, token, now))
}

fn admitted(entry: Result<Entry, String>) -> Result<App, Reply> {
    match entry {
        Ok(Entry::Ready(app)) => Ok(app),
        Ok(Entry::TurnedOff) => {
            Err(Reply::failure("AI apps are turned off in Aster Bridge. You can turn them on again there."))
        }
        Ok(Entry::Unknown) => Err(Reply::not_connected()),
        Err(error) => Err(Reply::trouble(&error)),
    }
}

fn in_force(db: &Database) -> InForce {
    Some((blocks::list(db).ok()?, blocks::hides_codes(db).ok()?))
}

fn still_allows(db: &Database, app_id: &str, action: Action, is_approved: bool) -> bool {
    let allows = |app: &App| match decide(&app.access, action, Pace::Usual) {
        Decision::Allow => true,
        Decision::Ask(_) => is_approved,
        Decision::Refuse(_) => false,
    };
    apps::turned_on(db).unwrap_or(false)
        && apps::list(db).is_ok_and(|apps| apps.iter().any(|app| app.id == app_id && allows(app)))
}

fn read(db: &Database, app: &App, action: Action, run: Read, args: Value) -> (Reply, usize, Outcome) {
    if let Some((reply, outcome)) = refusal(app, action) {
        return (reply, 0, outcome);
    }
    let answer = Args::new(args).map_err(Stop::Explain).and_then(|args| {
        let blocks = BlockSet::load(db, &app.id)?;
        run(&Mailbox::open(db, &blocks), args)
    });
    match answer {
        Ok(answer) => {
            let reply = Reply {
                text: answer.text,
                failed: false,
            };
            (reply, answer.items, Outcome::Done)
        }
        Err(stop) => stopped_by(stop),
    }
}

fn which_dates() -> Value {
    json!({
        "type": "string",
        "enum": ["one_date", "following", "every_date"],
        "description": "For a repeating event"
    })
}

fn fields(properties: Value, required: &[&str]) -> Value {
    json!({
        "type": "object",
        "properties": properties,
        "required": required,
        "additionalProperties": false,
    })
}

fn reads(
    action: Action,
    run: Read,
    title: &'static str,
    description: &'static str,
    input: Value,
) -> Offer {
    let tool = Tool {
        name: action.code().into(),
        title: title.into(),
        description: description.into(),
        input,
        read_only: true,
        destructive: false,
        open_world: false,
        idempotent: true,
    };
    Offer {
        action,
        run: Run::Read(run),
        tool,
    }
}

const OVERWRITES: [&str; 4] = ["respond_to_invitation", "cancel_invitation", "change_folder", "change_label"];

fn changes(
    action: Action,
    run: Prepare,
    name: &'static str,
    title: &'static str,
    description: &'static str,
    input: Value,
) -> Offer {
    let tool = Tool {
        name: name.into(),
        title: title.into(),
        description: description.into(),
        input,
        read_only: !action.is_change(),
        destructive: matches!(
            action,
            Action::DeleteForever
                | Action::DeleteContact
                | Action::DeleteRule
                | Action::DeleteAlias
                | Action::DeleteFolder
                | Action::TrashEvent
                | Action::TrashTask
                | Action::ChangeContact(_)
                | Action::ChangeEvent(_)
                | Action::ChangeTask(_)
                | Action::ChangeRule(_)
                | Action::ChangeAlias(_)
                | Action::CancelScheduled
                | Action::SetVacation
        ) || OVERWRITES.contains(&name),
        open_world: matches!(
            action,
            Action::SendMail(..) | Action::ScheduleMail(..) | Action::SetVacation | Action::Unsubscribe
        ),
        idempotent: !matches!(
            action,
            Action::SaveDraft
                | Action::SendMail(..)
                | Action::SaveAttachment
                | Action::ChangeContact(_)
                | Action::ChangeEvent(_)
                | Action::ChangeTask(_)
                | Action::ChangeRule(_)
                | Action::ChangeFolder
                | Action::ChangeLabel
                | Action::Unsubscribe
                | Action::ScheduleMail(..)
        ),
    };
    Offer {
        action,
        run: Run::Change(run),
        tool,
    }
}

fn check_request() -> Tool {
    Tool {
        name: CHECK_REQUEST.into(),
        title: "Check a request".into(),
        description: "Gets the result of an earlier request that was still waiting for the user's approval or \
                      still being worked on."
            .into(),
        input: fields(
            json!({"request_id": {"type": "string", "description": "The request ID from the earlier reply."}}),
            &["request_id"],
        ),
        read_only: true,
        destructive: false,
        open_world: false,
        idempotent: true,
    }
}

fn invites(offer: Offer) -> Offer {
    match offer.run {
        Run::Change(prepare) => Offer { run: Run::Invite(prepare), ..offer },
        _ => offer,
    }
}

pub(super) async fn own_of(ctx: &JmapContext) -> Own {
    own_in(&*ctx.session.read().await)
}

pub(crate) fn own_in(session: &Session) -> Own {
    let mut addresses = vec![session.email.to_string()];
    for identity in &session.send_identities {
        let known = addresses
            .iter()
            .any(|one| one.eq_ignore_ascii_case(&identity.address));
        if identity.enabled && !identity.sending_disabled && !known {
            addresses.push(identity.address.to_string());
        }
    }
    Own {
        default: session.default_sender_address(),
        addresses,
    }
}

fn offers() -> Vec<Offer> {
    let message_id =
        json!({"type": "string", "description": "The ID in square brackets from search_mail."});
    let message_ids = json!({
        "type": "array",
        "items": {"type": "string"},
        "minItems": 1,
        "maxItems": 50,
        "description": "The IDs in square brackets from search_mail.",
    });
    let people = |description: &str| {
        json!({"type": "array", "items": {"type": "string"}, "description": format!("{description} Email addresses.")})
    };
    let subject = json!({"type": "string", "description": "The subject. A reply uses the original subject when this is left out."});
    let body = json!({"type": "string", "description": "The text of the email, as plain text."});
    let from = json!({"type": "string", "description": "Which of the user's own addresses to send from. Without it, Aster Bridge picks the right one."});
    let reply_to = json!({"type": "string", "description": "The ID of the message this answers, from search_mail."});
    let reply_all = json!({"type": "boolean", "description": "true to answer everyone on the original message."});
    let scheduled_id = json!({"type": "string", "description": "The ID in square brackets from list_scheduled."});
    let send_at = json!({"type": "string", "description": "When to send it, as YYYY-MM-DDTHH:MM. Up to 90 days ahead."});
    let time_zone = json!({"type": "string", "description": "The time zone of send_at, such as Europe/Berlin."});
    let schedule = Action::ScheduleMail(Recipients::AlwaysAllowed, MailContent::Written);
    let send = Action::SendMail(Recipients::AlwaysAllowed, MailContent::Written);
    vec![
        reads(
            Action::ListFolders,
            mail::list_folders,
            "List folders",
            "Lists the mail folders with their message and unread counts, and the label names. Also gives the date, time, and time zone.",
            fields(
                json!({"start": {"type": "integer", "minimum": 0, "description": "Where to continue a long list"}}),
                &[],
            ),
        ),
        reads(
            Action::SearchMail,
            mail::search,
            "Search mail",
            "Finds messages, newest first. Combine any of the filters, or leave them all out to list the latest \
             mail. Each result starts with the message ID in square brackets, which read_message and \
             read_conversation use.",
            fields(
                json!({
                    "text": {"type": "string", "description": "Words that all appear in the message: subject, sender, recipients, or body."},
                    "from": {"type": "string", "description": "Name or address of the sender."},
                    "subject": {"type": "string", "description": "Words in the subject."},
                    "folder": {"type": "string", "description": "Folder name from list_folders. Without it, every folder is searched."},
                    "after": {"type": "string", "description": "On or after this day, as YYYY-MM-DD."},
                    "before": {"type": "string", "description": "Before this day, as YYYY-MM-DD."},
                    "unread": {"type": "boolean", "description": "true for unread mail only, false for read mail only."},
                    "has_attachment": {"type": "boolean", "description": "true for mail with attachments only, false for mail without."},
                    "limit": {"type": "integer", "minimum": 1, "description": "How many results to return. The default is 20 and the most is 50."},
                    "cursor": {"type": "string", "description": "The cursor from the previous results, to continue the same search."},
                }),
                &[],
            ),
        ),
        Offer {
            run: Run::News,
            ..reads(
                Action::WhatsNew,
                news::whats_new,
                "What's new",
                "Shows mail that arrived since your last check, oldest first. Call it once without a cursor to set \
                 the starting point, then pass the cursor from the latest result each time.",
                fields(
                    json!({
                        "cursor": {"type": "string", "description": "The cursor from the latest whats_new result."},
                        "wait_seconds": {"type": "integer", "minimum": 0, "maximum": news::LONGEST_WAIT, "description": "How long to wait if there is no new mail yet. Needs a cursor."},
                        "limit": {"type": "integer", "minimum": 1, "maximum": 50, "description": "The most messages to show"},
                    }),
                    &[],
                ),
            )
        },
        reads(
            Action::ReadMessage,
            mail::read_message,
            "Read a message",
            "Opens one message with its sender, recipients, date, attachment names, and text. Long messages come \
             in parts.",
            fields(
                json!({
                    "message_id": message_id,
                    "start": {"type": "integer", "minimum": 0, "description": "Where to continue in a long message, as given at the end of the previous part."},
                }),
                &["message_id"],
            ),
        ),
        reads(
            Action::ReadConversation,
            mail::read_conversation,
            "Read a conversation",
            "Opens the latest messages of the conversation that a message belongs to, from oldest to newest.",
            fields(json!({"message_id": message_id}), &["message_id"]),
        ),
        changes(
            Action::SaveDraft,
            changes::save_draft,
            "save_draft",
            "Save a draft",
            "Saves an email in Drafts without sending it, so the user can check it first.",
            fields(
                json!({
                    "to": people("Who the email is for."),
                    "cc": people("Who gets a copy."),
                    "bcc": people("Who gets a hidden copy."),
                    "subject": subject,
                    "body": body,
                    "from": from,
                    "reply_to": reply_to,
                    "reply_all": reply_all,
                }),
                &["body"],
            ),
        ),
        changes(
            send,
            changes::send_mail,
            "send_mail",
            "Send an email",
            "Sends an email or a reply. Aster Bridge can ask the user to approve it first, so there's no need to \
             ask in the chat too.",
            fields(
                json!({
                    "to": people("Who the email is for. A reply goes to the sender of the original when this is left out."),
                    "cc": people("Who gets a copy."),
                    "bcc": people("Who gets a hidden copy."),
                    "subject": subject,
                    "body": body,
                    "from": from,
                    "reply_to": reply_to,
                    "reply_all": reply_all,
                }),
                &["body"],
            ),
        ),
        changes(
            send,
            changes::send_draft,
            "send_draft",
            "Send a draft",
            "Sends an email that is saved in Drafts, and then removes the draft.",
            fields(json!({"message_id": message_id, "from": from}), &["message_id"]),
        ),
        changes(
            send,
            changes::forward_message,
            "forward_message",
            "Forward an email",
            "Forwards a message with its attachments. Images inside the text are left out.",
            fields(
                json!({
                    "message_id": message_id,
                    "to": people("Who to forward the message to."),
                    "cc": people("Who gets a copy."),
                    "bcc": people("Who gets a hidden copy."),
                    "note": {"type": "string", "description": "Text to add above the forwarded message."},
                    "from": from,
                }),
                &["message_id", "to"],
            ),
        ),
        changes(
            Action::MoveMail,
            changes::move_mail,
            "move_mail",
            "Move mail",
            "Moves messages to another folder.",
            fields(
                json!({
                    "message_ids": message_ids,
                    "folder": {"type": "string", "description": "Folder name from list_folders."},
                }),
                &["message_ids", "folder"],
            ),
        ),
        changes(
            Action::LabelMail,
            changes::label_mail,
            "label_mail",
            "Label mail",
            "Adds labels to messages or removes them. A label that doesn't exist yet is created.",
            fields(
                json!({
                    "message_ids": message_ids,
                    "add": {"type": "array", "items": {"type": "string"}, "description": "Names of the labels to add."},
                    "remove": {"type": "array", "items": {"type": "string"}, "description": "Names of the labels to remove."},
                }),
                &["message_ids"],
            ),
        ),
        changes(
            Action::MarkMail,
            changes::mark_mail,
            "mark_mail",
            "Mark mail",
            "Marks messages as read or unread, and adds or removes their star.",
            fields(
                json!({
                    "message_ids": message_ids,
                    "read": {"type": "boolean", "description": "true for read, false for unread."},
                    "starred": {"type": "boolean", "description": "true to add the star, false to remove it."},
                }),
                &["message_ids"],
            ),
        ),
        changes(
            Action::TrashMail,
            changes::trash_mail,
            "trash_mail",
            "Move mail to Trash",
            "Moves messages to Trash. The user can still get them back from there.",
            fields(json!({"message_ids": message_ids}), &["message_ids"]),
        ),
        changes(
            Action::DeleteForever,
            changes::delete_forever,
            "delete_forever",
            "Delete mail forever",
            "Deletes messages for good. They can't be restored, so use trash_mail unless the user asked for \
             this. Put all the messages in one call.",
            fields(json!({"message_ids": message_ids}), &["message_ids"]),
        ),
        changes(
            Action::ReadAttachment,
            changes::read_attachment,
            "read_attachment",
            "Read an attachment",
            "Reads the text in an attached text, CSV, HTML, calendar, email, Word, Excel, PowerPoint, or PDF file. \
             It can't read scans or pictures. For other kinds of files, use save_attachment.",
            fields(
                json!({
                    "message_id": {"type": "string", "description": "From search_mail"},
                    "file": {"type": "string", "description": "Name or number. Needed when there are several"},
                    "start": {"type": "integer", "minimum": 0, "description": "Where to continue a long file"},
                }),
                &["message_id"],
            ),
        ),
        changes(
            Action::SaveAttachment,
            changes::save_attachment,
            "save_attachment",
            "Save attachments",
            "Saves attachments to the Aster Mail folder in the user's Downloads folder and returns where they \
             are. Without \"file\", it saves all of them.",
            fields(
                json!({
                    "message_id": {"type": "string", "description": "From search_mail"},
                    "file": {"type": "string", "description": "Name or number of one attachment"},
                }),
                &["message_id"],
            ),
        ),
        changes(
            Action::ReadContacts,
            contacts::find_contacts,
            "find_contacts",
            "Find contacts",
            "Finds people in the user's contacts by any part of a name, email address, phone number, company, or \
             note. Without \"query\", it lists everyone.",
            fields(
                json!({
                    "query": {"type": "string", "description": "What to look for, or a contact ID"},
                    "limit": {"type": "integer", "minimum": 1, "maximum": 50, "description": "20 by default"},
                    "start": {"type": "integer", "minimum": 0, "description": "Where to continue a long list"},
                }),
                &[],
            ),
        ),
        changes(
            Action::ChangeContact(Edit::Adds),
            contacts::save_contact,
            "save_contact",
            "Save a contact",
            "Adds a contact, or changes one when you give its \"contact_id\". Only the fields you give change. To \
             clear a field, give an empty value.",
            fields(
                json!({
                    "contact_id": {"type": "string", "description": "From find_contacts"},
                    "first_name": {"type": "string", "description": "First name"},
                    "last_name": {"type": "string", "description": "Last name"},
                    "emails": {"type": "array", "items": {"type": "string"}, "description": "The full list"},
                    "phones": {"type": "array", "items": {"type": "string"}, "description": "The full list"},
                    "company": {"type": "string", "description": "Company"},
                    "job_title": {"type": "string", "description": "Job title"},
                    "birthday": {"type": "string", "description": "YYYY-MM-DD"},
                    "notes": {"type": "string", "description": "Notes"},
                }),
                &[],
            ),
        ),
        changes(
            Action::DeleteContact,
            contacts::delete_contacts,
            "delete_contacts",
            "Delete contacts forever",
            "Deletes contacts forever. The user is always asked first.",
            fields(
                json!({
                    "contact_ids": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": "IDs from find_contacts, up to 50"
                    },
                }),
                &["contact_ids"],
            ),
        ),
        changes(
            Action::ReadCalendar,
            calendar::find_events,
            "find_events",
            "Find events",
            "Lists events in the next 30 days, or between two dates. Also finds events by words in the title, \
             place, notes, or people. For tasks, use find_tasks.",
            fields(
                json!({
                    "from": {"type": "string", "description": "YYYY-MM-DD"},
                    "to": {"type": "string", "description": "YYYY-MM-DD"},
                    "query": {"type": "string", "description": "Words to find"},
                    "event_id": {"type": "string", "description": "One event in full"},
                    "calendar": {"type": "string", "description": "Name"},
                    "limit": {"type": "integer", "description": "25 by default"},
                    "start": {"type": "integer", "description": "Skip this many"},
                }),
                &[],
            ),
        ),
        changes(
            Action::ReadCalendar,
            calendar::find_free_time,
            "find_free_time",
            "Find free time",
            "Lists free times in the calendar. By default: the next 14 days, Monday to Friday, 09:00 to 17:00.",
            fields(
                json!({
                    "minutes": {"type": "integer", "description": "Shortest length"},
                    "from": {"type": "string", "description": "YYYY-MM-DD"},
                    "to": {"type": "string", "description": "YYYY-MM-DD"},
                    "days": {"type": "array", "items": {"type": "string"}, "description": "Such as Monday"},
                    "day_start": {"type": "string", "description": "HH:MM"},
                    "day_end": {"type": "string", "description": "HH:MM"},
                    "time_zone": {"type": "string", "description": "Such as Europe/Berlin"},
                    "limit": {"type": "integer", "description": "20 by default"},
                }),
                &["minutes"],
            ),
        ),
        changes(
            Action::ChangeEvent(Edit::Adds),
            calendar::save_event,
            "save_event",
            "Save an event",
            "Adds an event, or changes only the given fields of \"event_id\". Never tells the guests.",
            fields(
                json!({
                    "event_id": {"type": "string", "description": "From find_events"},
                    "title": {"type": "string", "description": "Title"},
                    "start": {"type": "string", "description": "YYYY-MM-DDTHH:MM, or YYYY-MM-DD for all day"},
                    "end": {"type": "string", "description": "Like start. All day: the last day"},
                    "time_zone": {"type": "string", "description": "Such as Europe/Berlin"},
                    "place": {"type": "string", "description": "Place"},
                    "notes": {"type": "string", "description": "Notes"},
                    "calendar": {"type": "string", "description": "For a new event"},
                    "repeat": {
                        "type": "string",
                        "enum": ["daily", "weekly", "monthly", "yearly"],
                        "description": "For a new event"
                    },
                    "repeat_until": {"type": "string", "description": "YYYY-MM-DD"},
                    "applies_to": which_dates(),
                    "date": {"type": "string", "description": "As in find_events"},
                }),
                &[],
            ),
        ),
        changes(
            Action::TrashEvent,
            calendar::trash_event,
            "trash_event",
            "Move an event to the trash",
            "Moves an event to the trash. Removing only some dates can't be undone.",
            fields(
                json!({
                    "event_id": {"type": "string", "description": "From find_events"},
                    "applies_to": which_dates(),
                    "date": {"type": "string", "description": "As in find_events"},
                }),
                &["event_id"],
            ),
        ),
        changes(
            Action::ReadCalendar,
            calendar::find_tasks,
            "find_tasks",
            "Find tasks",
            "Lists the user's open calendar tasks, overdue ones first. Also finds tasks by words or dates.",
            fields(
                json!({
                    "query": {"type": "string", "description": "Words to find"},
                    "from": {"type": "string", "description": "YYYY-MM-DD"},
                    "to": {"type": "string", "description": "YYYY-MM-DD"},
                    "include_done": {"type": "boolean", "description": "Finished tasks too"},
                    "task_id": {"type": "string", "description": "One task in full"},
                    "calendar": {"type": "string", "description": "Name"},
                    "limit": {"type": "integer", "description": "50 by default"},
                    "start": {"type": "integer", "description": "Skip this many"},
                }),
                &[],
            ),
        ),
        changes(
            Action::ChangeTask(Edit::Adds),
            calendar::save_task,
            "save_task",
            "Save a task",
            "Adds a task, or changes only the given fields of \"task_id\". Also marks a task as done or not done.",
            fields(
                json!({
                    "task_id": {"type": "string", "description": "From find_tasks"},
                    "title": {"type": "string", "description": "Title"},
                    "start": {"type": "string", "description": "YYYY-MM-DDTHH:MM, or YYYY-MM-DD for all day. Needed for a new task"},
                    "end": {"type": "string", "description": "Like start"},
                    "time_zone": {"type": "string", "description": "Such as Europe/Berlin"},
                    "place": {"type": "string", "description": "Place"},
                    "notes": {"type": "string", "description": "Notes"},
                    "done": {"type": "boolean", "description": "For a task that exists"},
                    "date": {"type": "string", "description": "Which date of a repeating task is done"},
                    "calendar": {"type": "string", "description": "For a new task"},
                    "repeat": {
                        "type": "string",
                        "enum": ["daily", "weekly", "monthly", "yearly"],
                        "description": "For a new task"
                    },
                    "repeat_until": {"type": "string", "description": "YYYY-MM-DD"},
                }),
                &[],
            ),
        ),
        changes(
            Action::TrashTask,
            calendar::trash_task,
            "trash_task",
            "Move a task to the trash",
            "Moves a task to the trash. A repeating task goes with every date.",
            fields(
                json!({"task_id": {"type": "string", "description": "From find_tasks"}}),
                &["task_id"],
            ),
        ),
        invites(changes(
            send,
            calendar::respond_to_invitation,
            "respond_to_invitation",
            "Answer an invitation",
            "Answers the invitation on an email. Aster saves the answer in the calendar and emails it to the \
             organizer. Use this only when the user chose the answer.",
            fields(
                json!({
                    "message_id": message_id,
                    "response": {"type": "string", "enum": ["accepted", "tentative", "declined"], "description": "The user's answer"},
                }),
                &["message_id", "response"],
            ),
        )),
        invites(changes(
            send,
            calendar::send_invitation,
            "send_invitation",
            "Invite people to an event",
            "Emails an event to people and adds them to it. Without people, sends the current details to everyone \
             already invited, for example after a change.",
            fields(
                json!({
                    "event_id": {"type": "string", "description": "From find_events"},
                    "people": people("Who to invite."),
                }),
                &["event_id"],
            ),
        )),
        invites(changes(
            send,
            calendar::cancel_invitation,
            "cancel_invitation",
            "Cancel an event with guests",
            "Emails everyone invited that the event is canceled, and moves it to the trash. With people, takes only \
             them off the event and tells them.",
            fields(
                json!({
                    "event_id": {"type": "string", "description": "From find_events"},
                    "people": people("Who to take off."),
                }),
                &["event_id"],
            ),
        )),
        changes(
            Action::ReadRules,
            rules::find_rules,
            "find_rules",
            "Find mail rules",
            "Lists the user's mail rules and what they do. With rule_id, also gives the conditions and actions \
             in the form that save_rule takes.",
            fields(
                json!({
                    "rule_id": {"type": "string", "description": "Show one rule in full"},
                    "start": {"type": "integer", "minimum": 0, "description": "Skip this many"},
                }),
                &[],
            ),
        ),
        changes(
            Action::ChangeRule(RuleEffect::SortsMail),
            rules::save_rule,
            "save_rule",
            "Add or change a mail rule",
            "Adds a rule that sorts new mail, or changes one if you give rule_id. When changing a rule, give only \
             what changes. A new list of conditions or actions replaces the old list. Rules can't forward mail or \
             reply to it.",
            fields(
                json!({
                    "rule_id": {"type": "string", "description": "From find_rules. Leave out to add a rule"},
                    "name": {"type": "string", "description": "Needed for a new rule"},
                    "match": {"type": "string", "enum": ["all", "any"], "description": "Default: all"},
                    "conditions": {
                        "type": "array",
                        "items": rules::condition_shape(),
                        "description": "Such as {\"field\": \"from\", \"op\": \"matches_domain\", \"value\": \
                            \"shop.com\"}"
                    },
                    "actions": {
                        "type": "array",
                        "items": rules::action_shape(),
                        "description": "Such as {\"type\": \"move_to\", \"folder\": \"Receipts\"}"
                    },
                    "on": {"type": "boolean", "description": "Turn the rule on or off"},
                    "run_on_existing": {"type": "boolean", "description": "Also sort mail that already arrived"},
                }),
                &[],
            ),
        ),
        changes(
            Action::DeleteRule,
            rules::delete_rule,
            "delete_rule",
            "Delete a mail rule",
            "Deletes a mail rule for good. The user is asked first. To pause a rule, use save_rule with on: false.",
            fields(json!({"rule_id": {"type": "string", "description": "From find_rules"}}), &["rule_id"]),
        ),
        changes(
            Action::ReadAliases,
            aliases::find_aliases,
            "find_aliases",
            "Find aliases",
            "Lists the user's email aliases, whether they are on, and their notes.",
            fields(
                json!({
                    "query": {"type": "string", "description": "Part of an address or note"},
                    "limit": {"type": "integer", "minimum": 1, "maximum": 200, "description": "Default: 50"},
                    "start": {"type": "integer", "minimum": 0, "description": "Skip this many"},
                }),
                &[],
            ),
        ),
        changes(
            Action::ChangeAlias(AliasEffect::Adjusts),
            aliases::save_alias,
            "save_alias",
            "Change an alias",
            "Turns an alias on or off, or changes its note. New aliases can only be created in Aster Mail.",
            fields(
                json!({
                    "alias": {"type": "string", "description": "The alias address or its ID"},
                    "on": {"type": "boolean", "description": "Whether mail to it arrives"},
                    "note": {"type": "string", "description": "Up to 500 characters. Empty removes it"},
                }),
                &["alias"],
            ),
        ),
        changes(
            Action::DeleteAlias,
            aliases::delete_alias,
            "delete_alias",
            "Delete an alias",
            "Deletes an alias for good, so mail to it stops arriving. The user is asked first. To pause an alias, \
             use save_alias with on: false.",
            fields(
                json!({"alias": {"type": "string", "description": "The alias address or its ID"}}),
                &["alias"],
            ),
        ),
        changes(
            Action::ChangeFolder,
            places::create_folder,
            "create_folder",
            "Create a folder",
            "Creates a mail folder, on its own or inside another one.",
            fields(
                json!({
                    "name": {"type": "string", "description": "Up to 100 characters, without a slash"},
                    "inside": {"type": "string", "description": "The folder to put it in, by path"},
                    "color": {"type": "string", "enum": places::COLORS.map(|(name, _)| name), "description": "Color of the folder"},
                }),
                &["name"],
            ),
        ),
        changes(
            Action::ChangeFolder,
            places::change_folder,
            "change_folder",
            "Change a folder",
            "Renames a folder or changes its color. Aster's own folders, such as Inbox, can't be changed.",
            fields(
                json!({
                    "folder": {"type": "string", "description": "Name or path from list_folders"},
                    "name": {"type": "string", "description": "The new name"},
                    "color": {"type": "string", "enum": places::COLORS.map(|(name, _)| name), "description": "The new color"},
                }),
                &["folder"],
            ),
        ),
        changes(
            Action::DeleteFolder,
            places::delete_folder,
            "delete_folder",
            "Delete a folder",
            "Deletes a folder and moves its emails to the inbox. No email is deleted. The user is asked first.",
            fields(
                json!({"folder": {"type": "string", "description": "Name or path from list_folders"}}),
                &["folder"],
            ),
        ),
        changes(
            Action::ChangeLabel,
            places::create_label,
            "create_label",
            "Create a label",
            "Creates a label. To add labels to messages, use label_mail.",
            fields(
                json!({
                    "name": {"type": "string", "description": "Up to 100 characters, without a slash"},
                    "color": {"type": "string", "enum": places::COLORS.map(|(name, _)| name), "description": "Color of the label"},
                }),
                &["name"],
            ),
        ),
        changes(
            Action::ChangeLabel,
            places::change_label,
            "change_label",
            "Change a label",
            "Renames a label or changes its color, everywhere the label is used.",
            fields(
                json!({
                    "label": {"type": "string", "description": "The label's name"},
                    "name": {"type": "string", "description": "The new name"},
                    "color": {"type": "string", "enum": places::COLORS.map(|(name, _)| name), "description": "The new color"},
                }),
                &["label"],
            ),
        ),
        changes(
            Action::ReportSpam,
            changes::report_spam,
            "report_spam",
            "Report spam",
            "Moves received messages to Spam. It doesn't block the sender.",
            fields(
                json!({"message_ids": {"type": "array", "items": {"type": "string"}, "minItems": 1, "maxItems": 50, "description": "IDs from search_mail"}}),
                &["message_ids"],
            ),
        ),
        changes(
            Action::NotSpam,
            changes::not_spam,
            "not_spam",
            "Mark as not spam",
            "Moves messages from Spam back to the inbox.",
            fields(
                json!({"message_ids": {"type": "array", "items": {"type": "string"}, "minItems": 1, "maxItems": 50, "description": "IDs from search_mail"}}),
                &["message_ids"],
            ),
        ),
        changes(
            Action::BlockSender(BlockEffect::Stranger),
            senders::block,
            "block_mail_from",
            "Block mail from a sender",
            "Blocks addresses for the whole account, so new mail from them goes to Spam. It doesn't hide mail from AI apps. Only the user can do that, in Aster Bridge.",
            fields(
                json!({"addresses": {"type": "array", "items": {"type": "string"}, "minItems": 1, "maxItems": 20, "description": "Full email addresses to block"}}),
                &["addresses"],
            ),
        ),
        changes(
            Action::UnblockSender,
            senders::unblock,
            "unblock_mail_from",
            "Unblock mail from a sender",
            "Removes blocks that apply to the whole account. It can't change what the user hides from AI apps.",
            fields(
                json!({"addresses": {"type": "array", "items": {"type": "string"}, "minItems": 1, "maxItems": 20, "description": "Full email addresses to unblock"}}),
                &["addresses"],
            ),
        ),
        changes(
            Action::Unsubscribe,
            unsubscribe::unsubscribe,
            "unsubscribe",
            "Unsubscribe from a mailing list",
            "Unsubscribes with the details in the email's own header. The user always approves it. If the sender only \
             takes requests on a website, you get its domain and nothing is sent.",
            fields(
                json!({"message_id": {"type": "string", "description": "ID from search_mail of an email from the list"}}),
                &["message_id"],
            ),
        ),
        changes(
            schedule,
            scheduled::schedule_mail,
            "schedule_mail",
            "Schedule an email",
            "Sends an email or a reply later, without attachments. It goes out only while Aster Bridge is running, \
             so tell the user that. Aster Bridge can ask the user to approve it now.",
            fields(
                json!({
                    "to": people("Who the email is for."),
                    "cc": people("Who gets a copy."),
                    "bcc": people("Who gets a hidden copy."),
                    "subject": subject,
                    "body": body,
                    "from": from,
                    "reply_to": reply_to,
                    "reply_all": reply_all,
                    "send_at": send_at,
                    "time_zone": time_zone,
                }),
                &["body", "send_at"],
            ),
        ),
        changes(
            Action::ListScheduled,
            scheduled::list_scheduled,
            "list_scheduled",
            "List scheduled emails",
            "Lists the emails this app scheduled that are waiting, and what happened to those from the last 7 days.",
            fields(json!({}), &[]),
        ),
        changes(
            schedule,
            scheduled::change_scheduled_time,
            "change_scheduled_time",
            "Change when an email is sent",
            "Changes the time of a waiting email. To change its text or recipients, cancel it and schedule a new one.",
            fields(
                json!({"scheduled_id": scheduled_id, "send_at": send_at, "time_zone": time_zone}),
                &["scheduled_id", "send_at"],
            ),
        ),
        changes(
            Action::CancelScheduled,
            scheduled::cancel_scheduled,
            "cancel_scheduled",
            "Cancel a scheduled email",
            "Cancels an email that is still waiting, so it isn't sent.",
            fields(json!({"scheduled_id": scheduled_id}), &["scheduled_id"]),
        ),
        changes(
            Action::ReadVacation,
            vacation::find_vacation_reply,
            "find_vacation_reply",
            "Read the vacation reply",
            "Shows the user's automatic vacation reply, its dates, and whether it's on.",
            fields(json!({}), &[]),
        ),
        changes(
            Action::SetVacation,
            vacation::set_vacation_reply,
            "set_vacation_reply",
            "Turn on a vacation reply",
            "Turns on an automatic answer to everyone who emails the user. Aster Bridge always asks the user first. \
             Anything left out keeps its saved value, except the dates.",
            fields(
                json!({
                    "subject": {"type": "string", "description": "The subject of the automatic answer."},
                    "body": {"type": "string", "description": "The text of the automatic answer, as plain text."},
                    "start_date": {"type": "string", "description": "The first day, as YYYY-MM-DD in UTC. Without it, it starts now."},
                    "end_date": {"type": "string", "description": "The last day, as YYYY-MM-DD in UTC. Without it, it stays on until it's turned off."},
                    "only_outside_aster": {"type": "boolean", "description": "true to answer only people who don't use Aster."},
                }),
                &[],
            ),
        ),
        changes(
            Action::StopVacation,
            vacation::turn_off_vacation_reply,
            "turn_off_vacation_reply",
            "Turn off the vacation reply",
            "Stops the automatic vacation reply. Its text stays saved.",
            fields(json!({}), &[]),
        ),
    ]
}

#[cfg(test)]
mod tests {
    use super::super::blocks::Target;
    use super::super::changes_tests::office;
    use super::super::reading_tests::{Letter, LETTER, NOW};
    use super::*;

    fn marks_while_the_user_blocks(desk: &Desk<'_>, args: Args) -> Result<Plan, Stop> {
        let plan = changes::mark_mail(desk, args)?;
        blocks::add(desk.db, &Target::Sender("rosa@friends.test".to_string()), None, NOW).unwrap();
        Ok(plan)
    }

    #[tokio::test]
    async fn a_block_saved_while_a_change_is_prepared_stops_it() {
        let office = office().await;
        office.put(Letter { id: "n1", ..LETTER });
        let flags = || office.db.get_cached_message("n1").unwrap().unwrap().flags;
        let before = flags();
        let app = apps::list(&office.db)
            .unwrap()
            .into_iter()
            .find(|app| app.id == office.app_id)
            .unwrap();
        let args = json!({"message_ids": ["n1"], "read": true});
        let change = Change {
            key: key_of("mark_mail", &args),
            app,
            action: Action::MarkMail,
            prepare: marks_while_the_user_blocks,
            with_calendar: false,
            args,
            clock: Clock { at: NOW, since: Instant::now() },
        };
        let reply = office.gateway.clone().work("r1".to_string(), change).await;
        assert!(reply.failed, "{}", reply.text);
        assert_eq!(flags(), before, "{}", reply.text);
    }
}
