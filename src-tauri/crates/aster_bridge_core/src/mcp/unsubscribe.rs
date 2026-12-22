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
use std::sync::Arc;

use percent_encoding::percent_decode_str;
use reqwest::Url;

use super::args::Args;
use super::changes::{default_sender, finished, letter_preview, quiet, Desk, Job, Plan};
use super::compose::{self, Letter};
use super::contacts::explain;
use super::mail::{self, Answer, Stop};
use super::policy::Action;
use super::text::line;
use crate::db::CachedMessage;
use crate::error::BridgeError;
use crate::jmap::state::JmapContext;
use crate::list_unsubscribe::UnsubscribeHeaders;
use crate::message_render::sender_unverified;

const ONE_CLICK: &str = "List-Unsubscribe=One-Click";
const LONGEST_TEXT: usize = 500;
const WARNING: &str = "This email may be spam or from someone pretending to be the sender. Unsubscribing tells \
                       them that your address is in use.";

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Link {
    url: String,
    domain: String,
}

#[derive(Debug, PartialEq, Eq)]
struct Note {
    to: String,
    subject: String,
    body: String,
}

#[derive(Default)]
struct Ways {
    secure: Option<Link>,
    plain: Option<Link>,
    note: Option<Note>,
}

fn entries(list: &str) -> Option<Vec<&str>> {
    let mut found = Vec::new();
    let mut rest = list.trim();
    loop {
        let (entry, after) = rest.strip_prefix('<')?.split_once('>')?;
        found.push(entry.trim());
        rest = after.trim_start();
        if rest.is_empty() {
            return Some(found);
        }
        rest = rest.strip_prefix(',')?.trim_start();
    }
}

fn set_once<T>(place: &mut Option<T>, value: T) -> Option<()> {
    place.replace(value).is_none().then_some(())
}

fn ways(list: &str) -> Option<Ways> {
    let mut ways = Ways::default();
    for entry in entries(list)? {
        if entry.contains(|one: char| one.is_whitespace() || one.is_control()) {
            return None;
        }
        let (scheme, rest) = entry.split_once(':')?;
        match scheme.to_ascii_lowercase().as_str() {
            "https" => set_once(&mut ways.secure, link(entry)?)?,
            "http" => set_once(&mut ways.plain, link(entry)?)?,
            "mailto" => set_once(&mut ways.note, note(rest)?)?,
            _ => return None,
        }
    }
    Some(ways)
}

fn link(written: &str) -> Option<Link> {
    let url = Url::parse(written).ok()?;
    let domain = url.domain()?.to_string();
    let is_plain = url.username().is_empty() && url.password().is_none() && url.port().is_none();
    (is_plain && domain.contains('.')).then(|| Link { url: url.to_string(), domain })
}

fn decoded(written: &str) -> Option<String> {
    let text = percent_decode_str(written).decode_utf8().ok()?.into_owned();
    (line(&text, LONGEST_TEXT) == text).then_some(text)
}

fn note(written: &str) -> Option<Note> {
    let (to, details) = written.split_once('?').unwrap_or((written, ""));
    let to = decoded(to)?;
    if to.contains(['<', '>', ',', ';', ' ']) {
        return None;
    }
    let to = compose::address(&to).ok()?;
    let (mut subject, mut body) = (None, None);
    for detail in details.split('&').filter(|detail| !detail.is_empty()) {
        let (name, value) = detail.split_once('=')?;
        let place = match name.to_ascii_lowercase().as_str() {
            "subject" => &mut subject,
            "body" => &mut body,
            _ => return None,
        };
        set_once(place, decoded(value)?)?;
    }
    Some(Note {
        to,
        subject: subject.unwrap_or_else(|| "unsubscribe".to_string()),
        body: body.unwrap_or_default(),
    })
}

fn is_suspicious(message: &CachedMessage, headers: &UnsubscribeHeaders) -> bool {
    message.folder == "spam" || headers.failed_checks || sender_unverified(&mail::meta_of(message))
}

fn unreadable<T>() -> Result<T, Stop> {
    explain(
        "The unsubscribe details in this email are unusual, so Aster Bridge didn't use them. Nothing was sent. To \
         stop these emails, block the sender or move the emails to Spam.",
    )
}

pub(super) fn unsubscribe(desk: &Desk<'_>, mut args: Args) -> Result<Plan, Stop> {
    let id = args.required("message_id").map_err(Stop::Explain)?;
    finished(args)?;
    let message = desk.mailbox.message(&id)?;
    let Some(headers) = UnsubscribeHeaders::from_meta(&mail::meta_of(&message)) else {
        return explain(
            "Aster Bridge downloaded this email before it could save unsubscribe details. Nothing was sent. Try a \
             newer email from this sender, or ask the user to unsubscribe in Aster Mail.",
        );
    };
    if headers.is_unclear {
        return unreadable();
    }
    let Some(list) = &headers.list else {
        return explain(
            "This email doesn't include unsubscribe details that Aster Bridge can use. Nothing was sent. To stop \
             these emails, block the sender.",
        );
    };
    let Some(ways) = ways(list) else {
        return unreadable();
    };
    let is_one_click = headers.post.as_deref().is_some_and(|post| post.eq_ignore_ascii_case(ONE_CLICK));
    let suspicious = is_suspicious(&message, &headers);
    match ways {
        Ways { secure: Some(link), .. } if is_one_click => Ok(by_link(&message, link, suspicious)),
        Ways { note: Some(note), .. } => by_mail(desk, &message, note, suspicious),
        Ways { secure: Some(link), .. } | Ways { plain: Some(link), .. } => left_to_the_user(&link, suspicious),
        _ => unreadable(),
    }
}

fn about(message: &CachedMessage, suspicious: bool) -> Vec<(String, String)> {
    let shown = |text: &Option<String>| line(text.as_deref().unwrap_or_default(), 200);
    let mut fields = Vec::new();
    if suspicious {
        fields.push(("Warning".to_string(), WARNING.to_string()));
    }
    fields.push(("Stop emails from".to_string(), shown(&message.sender)));
    fields.push(("Found in".to_string(), shown(&message.subject)));
    fields
}

fn by_link(message: &CachedMessage, link: Link, suspicious: bool) -> Plan {
    let mut preview = quiet("Unsubscribe".to_string());
    preview.fields = about(message, suspicious);
    preview.fields.push(("Website".to_string(), link.domain.clone()));
    preview.fields.push((
        "How it works".to_string(),
        "Aster's server opens the unsubscribe link for you. The website doesn't see your IP address.".to_string(),
    ));
    Plan {
        action: Action::Unsubscribe,
        items: 1,
        preview,
        job: Job::Unsubscribe(link),
    }
}

fn by_mail(desk: &Desk<'_>, message: &CachedMessage, note: Note, suspicious: bool) -> Result<Plan, Stop> {
    if desk.own.holds(&note.to) {
        return unreadable();
    }
    let letter = Letter {
        from: default_sender(desk, message),
        to: vec![note.to],
        cc: Vec::new(),
        bcc: Vec::new(),
        subject: note.subject,
        body: note.body,
        answers: None,
    };
    let mut preview = letter_preview(desk, "Send an email to unsubscribe", &letter, None)?;
    preview.people = Vec::new();
    preview.fields.splice(0..0, about(message, suspicious));
    Ok(Plan {
        action: Action::Unsubscribe,
        items: 1,
        preview,
        job: Job::Send { app_id: desk.app_id.to_string(), letter },
    })
}

fn left_to_the_user(link: &Link, suspicious: bool) -> Result<Plan, Stop> {
    let mut text = format!(
        "This sender only takes requests on its website, {}. Nothing was sent. The user can open the email in \
         Aster Mail and use the unsubscribe link there.",
        link.domain
    );
    if suspicious {
        text.push_str(
            " This email may be spam or from someone pretending to be the sender, and unsubscribing tells them \
             that the user's address is in use.",
        );
    }
    explain(text)
}

pub(super) async fn ask_to_stop(ctx: &Arc<JmapContext>, link: &Link) -> Result<Answer, Stop> {
    let access_token = ctx.session.read().await.access_token.clone();
    let domain = &link.domain;
    match ctx.client.one_click_unsubscribe(&access_token, &link.url).await {
        Ok(true) => Ok(Answer {
            text: format!("Asked {domain} to stop these emails. It can take a few days for them to stop."),
            items: 1,
        }),
        Ok(false) => explain(format!(
            "{domain} didn't accept the request, so the user may still be subscribed. The user can unsubscribe in \
             Aster Mail, or you can block the sender."
        )),
        Err(BridgeError::Api(error)) if error.starts_with("429") => explain(format!(
            "Aster is getting too many unsubscribe requests, so nothing was sent to {domain}. Try again later."
        )),
        Err(_) => explain(format!(
            "Aster couldn't confirm that {domain} got the request. It may have gone through. The user can check in \
             Aster Mail."
        )),
    }
}
