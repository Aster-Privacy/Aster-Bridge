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
use serde_json::{json, Value};

use super::super::blocks::looks_like_code;
use super::super::changes::{
    letter_preview, names_sender, own_address, people, send_file, standing, still_allowed, Sender,
};
use super::super::compose::{self, Attached, Letter};
use super::super::mail::is_suspicious;
use super::super::people::addresses_of;
use super::super::policy::MailContent;
use super::told::{self, Version};
use super::*;
use crate::calendar::cache::derived_name;
use crate::db::{CachedAttachment, CachedMessage, ATTACHMENTS_FAILED, ATTACHMENTS_PENDING};
use crate::ics::invite::{guest_file, sequence_of, stamped, Guest, Invitation, Method, NotAnswerable};
use crate::jmap::state::JmapContext;

const FILE_NAME: &str = "invite.ics";
const HOW_TO_ANSWER: &str =
    "To respond from another calendar app, open the attached invite.ics file.";

#[derive(Debug, Clone, PartialEq, Eq)]
struct Mail {
    letter: Letter,
    file: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum After {
    Nothing,
    Save(SavedEvent),
    Trash(TrashedEvent),
}

impl After {
    fn version(&self) -> Option<Version<'_>> {
        match self {
            After::Nothing => None,
            After::Save(event) => {
                Some(Version { calendar: event.calendar, name: &event.name, etag: event.etag.as_deref()? })
            }
            After::Trash(event) => Some(Version { calendar: event.calendar, name: &event.name, etag: &event.etag }),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(in crate::mcp) struct Mailing {
    app_id: String,
    pub needs_automatic: bool,
    first: Option<SavedEvent>,
    mails: Vec<Mail>,
    told: Vec<String>,
    method: &'static str,
    after: After,
    note: Report,
    trouble: String,
}

impl Mailing {
    fn saved(&self) -> Option<&SavedEvent> {
        match &self.after {
            After::Save(event) => Some(event),
            _ => self.first.as_ref(),
        }
    }

    pub(in crate::mcp) fn version_before(&self) -> Option<String> {
        match &self.after {
            After::Trash(event) => Some(event.etag.clone()),
            _ => self.saved().and_then(|event| event.etag.clone()),
        }
    }

    pub(in crate::mcp) async fn version_after(&self, store: &CalendarStore) -> Option<String> {
        let (calendar, name) = match &self.after {
            After::Trash(event) => (event.calendar, &event.name),
            _ => self.saved().map(|event| (event.calendar, &event.name))?,
        };
        store.etag(calendar, name).await
    }
}

fn about(title: &str, said: impl Into<String>) -> Report {
    Report { said: said.into(), details: format!("Event: {title}") }
}

fn time_line(event: &Event, zone: Tz, now: i64) -> String {
    let Some(when) = When::of_event(event) else {
        return String::new();
    };
    let shown = when.shown(zone);
    let mut line = match when {
        When::Days { .. } => shown,
        When::Times { .. } => format!("{shown} ({})", zone.name()),
    };
    if let Some(repeats) = repeat_line(event, &[event], zone, now) {
        line.push_str(&format!(", {repeats}"));
    }
    line
}

fn subject(kind: &str, event: &Event, zone: Tz, now: i64) -> String {
    format!("{kind}: {} @ {}", title_of(event), time_line(event, zone, now))
}

fn event_fields(event: &Event, zone: Tz, now: i64) -> Vec<(String, String)> {
    let mut fields = vec![
        ("Event".to_string(), title_of(event)),
        ("When".to_string(), time_line(event, zone, now)),
    ];
    let place = text::line(field(event, "location"), TITLE_CHARS);
    if !place.is_empty() {
        fields.push(("Where".to_string(), place));
    }
    fields
}

fn letter_text(opening: String, event: &Event, organizer: &str, method: Method, when: &str) -> String {
    let mut lines = vec![opening, String::new(), format!("When: {when}")];
    for (label, name) in [("Where", "location"), ("Link", "conference_url")] {
        let value = text::line(field(event, name), TITLE_CHARS);
        if !value.is_empty() {
            lines.push(format!("{label}: {value}"));
        }
    }
    lines.push(format!("Organizer: {organizer}"));
    let notes = field(event, "description").trim();
    if !notes.is_empty() {
        lines.extend([String::new(), notes.to_string()]);
    }
    if method == Method::Request {
        lines.extend([String::new(), HOW_TO_ANSWER.to_string()]);
    }
    lines.join("\n")
}

fn letter(from: &str, to: Vec<String>, subject: String, body: String) -> Letter {
    Letter { from: from.to_string(), to, cc: Vec::new(), bcc: Vec::new(), subject, body, answers: None }
}

fn saved_as(entry: &Entry, event: &[Event]) -> Result<SavedEvent, Stop> {
    let refs: Vec<&Event> = event.iter().collect();
    let Ok(body) = ics::render_resource(
        &refs,
        entry.resource.uid_override.as_deref(),
        &entry.resource.stamps,
    ) else {
        return not_saved();
    };
    Ok(SavedEvent {
        calendar: entry.calendar,
        name: entry.resource.href.clone(),
        body: body.to_string(),
        etag: Some(entry.resource.etag.clone()),
        report: Report::default(),
    })
}

fn email_of(person: &Event) -> String {
    field(person, "email").trim().to_lowercase()
}

fn set_response(event: &mut Event, me: &str, response: &str) {
    if !event.get("attendees").is_some_and(Value::is_array) {
        event.insert("attendees".to_string(), json!([]));
    }
    let Some(listed) = event.get_mut("attendees").and_then(Value::as_array_mut) else {
        return;
    };
    let mine = listed.iter_mut().filter_map(Value::as_object_mut).find(|person| email_of(person) == me);
    match mine {
        Some(person) => {
            person.insert("response".to_string(), Value::from(response));
            person.remove("responded_at");
        }
        None => listed.push(json!({"email": me, "response": response, "is_organizer": false})),
    }
}

fn is_calendar_file(file: &CachedAttachment) -> bool {
    let kind = file.content_type.trim().to_ascii_lowercase();
    kind.starts_with("text/calendar")
        || kind.starts_with("application/ics")
        || file.name.trim().to_ascii_lowercase().ends_with(".ics")
}

fn unfolded(data: &[u8]) -> String {
    let mut joined = Vec::with_capacity(data.len());
    let mut rest = data;
    while let Some((first, after)) = rest.split_first() {
        rest = match rest {
            [b'\r', b'\n', b' ' | b'\t', next @ ..] | [b'\n', b' ' | b'\t', next @ ..] => next,
            _ => {
                joined.push(*first);
                after
            }
        };
    }
    String::from_utf8_lossy(&joined).into_owned()
}

fn invitation_file(desk: &Desk<'_>, id: &str) -> Result<CachedAttachment, Stop> {
    match desk.db.attachments_state(id)? {
        ATTACHMENTS_PENDING => {
            return explain("The attachments on this message are still downloading. Try again in a few minutes.")
        }
        ATTACHMENTS_FAILED => {
            return explain(
                "The invitation on this message couldn't be downloaded, so nothing was done. The user can \
                 answer it in Aster Mail.",
            )
        }
        _ => {}
    }
    let mut files = desk.db.get_message_attachments(id)?.into_iter().filter(is_calendar_file);
    let Some(file) = files.next() else {
        return explain("There is no invitation on this message.");
    };
    if files.any(|other| other.data != file.data) {
        return explain("This message has more than one calendar file. The user can open it in Aster Mail.");
    }
    if names_sender(desk.blocks, &file) || desk.blocks.names_hidden(&unfolded(&file.data)) {
        return blocked();
    }
    Ok(file)
}

fn blocked<T>() -> Result<T, Stop> {
    Err(Stop::Blocked(
        "Nothing was done, because this invitation includes something the user blocked.".to_string(),
    ))
}

fn unanswerable<T>(reason: NotAnswerable) -> Result<T, Stop> {
    explain(match reason {
        NotAnswerable::Canceled => "The organizer canceled this event, so there is nothing to answer.",
        NotAnswerable::NoRequest => "The calendar file on this message isn't an invitation, so there is nothing to answer.",
        NotAnswerable::OneDate => {
            "This invitation is for single dates of a repeating event. The user can answer it in Aster Calendar."
        }
        NotAnswerable::Broken => {
            "This invitation is damaged or incomplete, so nothing was sent. Ask the organizer for a new one."
        }
    })
}

struct Answered {
    organizer: String,
    sender: String,
    me: String,
    from: String,
    response: &'static str,
    label: &'static str,
    is_suspicious: bool,
}

impl Answered {
    fn is_from_organizer(&self) -> bool {
        self.sender == self.organizer
    }

    fn can_change_event(&self) -> bool {
        self.is_from_organizer() && !self.is_suspicious
    }

    fn warning(&self) -> Option<String> {
        let mut warnings = Vec::new();
        if self.is_suspicious {
            warnings.push("This email may be spam or from someone pretending to be the sender.".to_string());
        }
        if !self.is_from_organizer() {
            let sender = if self.sender.is_empty() { "an unknown sender" } else { &self.sender };
            warnings.push(format!("This email came from {sender}, but the reply goes to {}.", self.organizer));
        }
        (!warnings.is_empty()).then(|| warnings.join(" "))
    }
}

const REPLACES_NOTES: &str = "This answer replaces the notes in this event with the ones in the invitation.";
const MAYBE_TWICE: &str = "Some events couldn't be opened, so this one may now be in the calendar twice.";

fn chosen_response(args: &mut Args) -> Result<(&'static str, &'static str), Stop> {
    match args.required("response").map_err(Stop::Explain)?.trim() {
        "accepted" => Ok(("accepted", "Going")),
        "tentative" => Ok(("tentative", "Maybe")),
        "declined" => Ok(("declined", "Declined")),
        _ => explain("\"response\" can be accepted, tentative, or declined."),
    }
}

fn who_answers(
    desk: &Desk<'_>,
    message: &CachedMessage,
    invitation: &Invitation,
    (response, label): (&'static str, &'static str),
) -> Result<Answered, Stop> {
    let organizer = match compose::address(&invitation.organizer) {
        Ok(address) => address.to_lowercase(),
        Err(_) => return unanswerable(NotAnswerable::Broken),
    };
    if desk.own.holds(&organizer) {
        return explain("The user is the organizer of this event, so there is nothing to answer.");
    }
    let mut invited = invitation.people.iter().map(|person| person.to_lowercase());
    let Some((me, from)) = invited.find_map(|person| Some((person.clone(), own_address(desk.own, &person)?))) else {
        return explain("This invitation isn't addressed to any of the user's addresses, so nothing was sent.");
    };
    let senders = addresses_of(message.sender.as_deref().unwrap_or_default());
    let sender = senders.first().map(|one| one.to_lowercase()).unwrap_or_default();
    Ok(Answered { organizer, sender, me, from, response, label, is_suspicious: is_suspicious(message) })
}

fn new_event(desk: &Desk<'_>, invitation: &Invitation, event: &Event) -> Result<SavedEvent, Stop> {
    let Some(calendar) = desk.calendar.calendars.iter().find(|one| one.readable && one.writable) else {
        return explain("There is no calendar that Aster can add events to, so nothing was sent.");
    };
    let Ok(body) = ics::render_resource(&[event], None, &[]) else {
        return not_saved();
    };
    Ok(SavedEvent {
        calendar: calendar.id,
        name: derived_name(&invitation.component.uid),
        body: body.to_string(),
        etag: None,
        report: Report::default(),
    })
}

fn answered_entry(
    desk: &Desk<'_>,
    entry: &Entry,
    invitation: &Invitation,
    incoming: &Event,
    who: &Answered,
) -> Result<(SavedEvent, &'static str, bool), Stop> {
    if is_hidden(desk, entry) {
        return blocked();
    }
    ensure_writable(desk, entry.calendar)?;
    if field(entry.base(), "organizer_email").trim().to_lowercase() != who.organizer {
        return explain(
            "This event is already in the calendar with a different organizer, so nothing was sent. The user can \
             check it in Aster Mail.",
        );
    }
    let (sent, held) = (sequence_of(incoming), sequence_of(entry.base()));
    if held > sent {
        return explain(
            "This invitation was changed later, so nothing was sent. Answer the newest invitation to this event.",
        );
    }
    let mut members: Vec<Event> = entry.members().into_iter().cloned().collect();
    let is_newer = sent > held;
    let mut replaces_notes = false;
    let note = match (is_newer, who.can_change_event()) {
        (true, true) if members.len() > 1 => {
            return explain(
                "This invitation changes a repeating event that has its own changes on some dates. The user can \
                 open it in Aster Mail to answer.",
            )
        }
        (true, true) => {
            let Ok(mut updated) = ics::merge_component(Some(entry.base()), &invitation.component) else {
                return not_saved();
            };
            for name in ["tags", "reminder_minutes"] {
                let kept = entry.base().get(name).cloned().unwrap_or(Value::Null);
                updated.insert(name.to_string(), kept);
            }
            let notes = |event: &Event| field(event, "description").replace("\r\n", "\n").trim().to_string();
            let held_notes = notes(entry.base());
            replaces_notes = !held_notes.is_empty() && held_notes != notes(&updated);
            members = vec![updated];
            "Updates the event to match the invitation"
        }
        _ => "Saves only the answer and keeps the event's other details",
    };
    for event in &mut members {
        set_response(event, &who.me, who.response);
    }
    Ok((saved_as(entry, &members)?, note, replaces_notes))
}

pub(in crate::mcp) fn respond_to_invitation(desk: &Desk<'_>, mut args: Args) -> Result<Plan, Stop> {
    let id = args.required("message_id").map_err(Stop::Explain)?;
    let choice = chosen_response(&mut args)?;
    finished(args)?;
    let message = desk.mailbox.message(&id)?;
    let file = invitation_file(desk, &id)?;
    let invitation = match Invitation::read(&file.data) {
        Ok(invitation) => invitation,
        Err(reason) => return unanswerable(reason),
    };
    let Ok(mut event) = ics::merge_component(None, &invitation.component) else {
        return unanswerable(NotAnswerable::Broken);
    };
    if When::of_event(&event).is_none() {
        return unanswerable(NotAnswerable::Broken);
    }
    let holds_code = |name: &&str| looks_like_code("", field(&event, name));
    if desk.blocks.hides_codes() && ["title", "description", "location"].iter().any(holds_code) {
        return blocked();
    }
    let who = who_answers(desk, &message, &invitation, choice)?;
    set_response(&mut event, &who.me, who.response);

    let uid = invitation.component.uid.as_str();
    let stored = desk.calendar.events.iter().find(|entry| field(entry.base(), "uid") == uid);
    let (first, change, replaces_notes) = match stored {
        Some(entry) => {
            let (saved, change, replaces_notes) = answered_entry(desk, entry, &invitation, &event, &who)?;
            (Some(saved), change, replaces_notes)
        }
        None if who.response == "declined" => (None, "Doesn't add the event", false),
        None => (Some(new_event(desk, &invitation, &event)?), "Adds the event", false),
    };

    let zone = ics::host_tz();
    let title = title_of(&event);
    let body = format!("{} replied {} to {title}.\n\nWhen: {}", who.me, who.label, time_line(&event, zone, desk.now));
    let reply = letter(&who.from, vec![who.organizer.clone()], subject(who.label, &event, zone, desk.now), body);
    let mut preview = letter_preview(desk, "Answer an invitation", &reply, Some(FILE_NAME.to_string()))?;
    preview.fields.extend(event_fields(&event, zone, desk.now));
    let link = text::line(field(&event, "conference_url"), TITLE_CHARS);
    if !link.is_empty() {
        preview.fields.push(("Link".to_string(), link));
    }
    preview.fields.push(("Your answer".to_string(), who.label.to_string()));
    preview.fields.push(("Organizer".to_string(), who.organizer.clone()));
    preview.fields.push(("Calendar".to_string(), change.to_string()));
    let mut note = format!("The answer is {}.", who.label);
    let mut content = MailContent::Written;
    if let Some(warning) = who.warning() {
        note.push_str(&format!(" {warning}"));
        preview.fields.push(("Check this".to_string(), warning));
        content = MailContent::WithFiles;
    }
    if replaces_notes {
        note.push_str(&format!(" {REPLACES_NOTES}"));
        preview.fields.push(("Check this".to_string(), REPLACES_NOTES.to_string()));
        content = MailContent::WithFiles;
    }
    if stored.is_none() && first.is_some() && desk.calendar.is_incomplete() {
        note.push_str(&format!(" {MAYBE_TWICE}"));
        preview.fields.push(("Check this".to_string(), MAYBE_TWICE.to_string()));
    }
    let trouble = match first.is_some() {
        true => "The answer is saved in the calendar, but the organizer wasn't told. To try again, use respond_to_invitation the same way.",
        false => "The organizer wasn't told. To try again, use respond_to_invitation the same way.",
    };
    let recipients = standing(desk, &reply.to)?;
    let guest = Guest { email: who.me.clone(), response: who.response.to_string() };
    let file = invitation.reply(&who.organizer, &guest);
    Ok(Plan {
        action: Action::SendMail(recipients, content),
        items: 1,
        preview,
        job: Job::Invite(Mailing {
            app_id: desk.app_id.to_string(),
            needs_automatic: false,
            first,
            mails: vec![Mail { letter: reply, file }],
            told: Vec::new(),
            method: Method::Reply.name(),
            after: After::Nothing,
            note: about(&title, note),
            trouble: trouble.to_string(),
        }),
    })
}

struct Hosted<'a> {
    entry: &'a Entry,
    event: Event,
    from: String,
    me: String,
}

fn hosted<'a>(desk: &Desk<'a>, id: &str) -> Result<Hosted<'a>, Stop> {
    let entry = known(desk, id)?;
    ensure_writable(desk, entry.calendar)?;
    let members = entry.members();
    let event = members[0].clone();
    if members.len() > 1 || !field(&event, "recurrence_id").is_empty() {
        return explain(
            "Some dates of this repeating event have their own details, and Aster Bridge can't send those. The \
             user can invite people in Aster Calendar.",
        );
    }
    if When::of_event(&event).is_none() {
        return not_saved();
    }
    let listed = attendees(&event);
    let leader = listed.iter().find(|person| person.get("is_organizer") == Some(&Value::Bool(true)));
    let organizer = match field(&event, "organizer_email").trim().to_lowercase() {
        written if written.is_empty() => leader.map(|person| email_of(person)),
        written => Some(written),
    };
    let from = match &organizer {
        Some(address) => own_address(desk.own, address),
        None => Some(desk.own.default.clone()),
    };
    let Some(from) = from else {
        return explain("Only the organizer can invite people or cancel, and the user isn't the organizer of this event.");
    };
    let me = compose::address(&from).map_err(Stop::Explain)?.to_lowercase();
    Ok(Hosted { entry, event, from, me })
}

impl Hosted<'_> {
    fn guests(&self, desk: &Desk<'_>) -> Vec<String> {
        let mut guests: Vec<String> = Vec::new();
        for email in attendees(&self.event).into_iter().map(email_of) {
            if !email.is_empty() && !desk.own.holds(&email) && !guests.contains(&email) {
                guests.push(email);
            }
        }
        guests
    }

    fn version(&self) -> Version<'_> {
        let resource = &self.entry.resource;
        Version { calendar: self.entry.calendar, name: &resource.href, etag: &resource.etag }
    }

    fn set_sequence(&mut self, sequence: i64) {
        self.event.insert("sequence".to_string(), Value::from(sequence));
    }

    fn lead(&mut self) {
        self.event.insert("organizer_email".to_string(), Value::from(self.me.clone()));
        let me = self.me.clone();
        if !attendees(&self.event).into_iter().any(|person| email_of(person) == me) {
            set_response(&mut self.event, &me, "accepted");
        }
        let listed = self.event.get_mut("attendees").and_then(Value::as_array_mut);
        for person in listed.into_iter().flatten().filter_map(Value::as_object_mut) {
            let leads = email_of(person) == me;
            person.insert("is_organizer".to_string(), Value::Bool(leads));
        }
    }

    fn remove(&mut self, people: &[String]) {
        if let Some(listed) = self.event.get_mut("attendees").and_then(Value::as_array_mut) {
            listed.retain(|one| one.as_object().is_none_or(|person| !people.contains(&email_of(person))));
        }
    }

    fn mails(&self, method: Method, letter: &Letter, only_the_reader: bool) -> Result<Vec<Mail>, Stop> {
        let hides_guests = self.event.get("guests_can_see_guests") == Some(&Value::Bool(false));
        let listed: Vec<Guest> = attendees(&self.event)
            .into_iter()
            .map(|person| Guest { email: email_of(person), response: field(person, "response").to_string() })
            .filter(|guest| compose::address(&guest.email).is_ok())
            .collect();
        let mut event = self.event.clone();
        if let Some(uid) = &self.entry.resource.uid_override {
            event.insert("uid".to_string(), Value::from(uid.clone()));
        }
        let mut mails = Vec::new();
        for reader in &letter.to {
            let is_shown = |guest: &&Guest| match only_the_reader || hides_guests {
                true => guest.email == *reader || (guest.email == self.me && !only_the_reader),
                false => true,
            };
            let guests: Vec<Guest> = listed
                .iter()
                .filter(is_shown)
                .map(|guest| Guest { email: guest.email.clone(), response: guest.response.clone() })
                .collect();
            let Ok(file) = guest_file(&event, method, &self.me, &guests) else {
                return explain("Aster Bridge couldn't write an invitation for this event, so nothing was sent.");
            };
            mails.push(Mail { letter: Letter { to: vec![reader.clone()], ..letter.clone() }, file });
        }
        Ok(mails)
    }
}

fn named_people(desk: &Desk<'_>, args: &mut Args) -> Result<Vec<String>, Stop> {
    let mut named: Vec<String> = Vec::new();
    for person in people(args, "people")?.into_iter().map(|one| one.to_lowercase()) {
        if desk.own.holds(&person) {
            return explain(format!("{person} is one of the user's own addresses. Leave it out of \"people\"."));
        }
        if !named.contains(&person) {
            named.push(person);
        }
    }
    Ok(named)
}

fn can_be_written_to(guests: &[String]) -> Result<(), Stop> {
    let is_bare = |guest: &String| !guest.contains(['<', '>']) && compose::address(guest).is_ok();
    if guests.iter().all(is_bare) {
        return Ok(());
    }
    explain(
        "Someone on this event has an address that isn't an email address, so nothing was sent. The user can correct \
         it in Aster Calendar. To write to the other guests only, give their addresses in \"people\".",
    )
}

fn within_guest_limit(guests: &[String]) -> Result<(), Stop> {
    match guests.len() > MOST_PEOPLE {
        true => explain(format!(
            "Aster Bridge can send an event to up to {MOST_PEOPLE} people. The user can invite more in Aster Calendar."
        )),
        false => Ok(()),
    }
}

fn guests_shown(host: &Hosted<'_>, guests: &[String]) -> (String, String) {
    let shown = match host.event.get("guests_can_see_guests") == Some(&Value::Bool(false)) {
        true => "Each person sees only their own address".to_string(),
        false => guests.join(", "),
    };
    ("Guest list".to_string(), shown)
}

pub(in crate::mcp) fn send_invitation(desk: &Desk<'_>, mut args: Args) -> Result<Plan, Stop> {
    let id = args.required("event_id").map_err(Stop::Explain)?;
    let named = named_people(desk, &mut args)?;
    finished(args)?;
    let mut host = hosted(desk, &id)?;
    if field(&host.event, "status") == "cancelled" {
        return explain("This event is canceled, so nobody was invited.");
    }
    let is_update = named.is_empty();
    let to = if is_update { host.guests(desk) } else { named };
    if to.is_empty() {
        return explain("Nobody is on this event yet. To invite someone, give their address in \"people\".");
    }
    can_be_written_to(&to)?;
    host.lead();
    let before = attendees(&host.event);
    let was_on_it = to.iter().any(|person| before.iter().any(|one| email_of(one) == *person));
    for person in &to {
        if !attendees(&host.event).into_iter().any(|one| email_of(one) == *person) {
            set_response(&mut host.event, person, "needs_action");
        }
    }
    let guests = host.guests(desk);
    within_guest_limit(&guests)?;
    let told = told::people(desk.db, &host.version())?;
    let was_told = to.iter().any(|person| told.contains(person));
    let sequence = sequence_of(&host.event);
    if was_told || (was_on_it && !is_update) {
        host.set_sequence(sequence + 2);
    } else if is_update || sequence > 0 {
        host.set_sequence(sequence + 1);
    }

    let zone = ics::host_tz();
    let title = title_of(&host.event);
    let (kind, opening) = match is_update {
        true => ("Updated invitation", format!("{} updated {title}.", host.me)),
        false => ("Invitation", format!("{} invites you to {title}.", host.me)),
    };
    let body = letter_text(opening, &host.event, &host.me, Method::Request, &time_line(&host.event, zone, desk.now));
    let shown = letter(&host.from, to, subject(kind, &host.event, zone, desk.now), body);
    let heading = if is_update { "Send an updated invitation" } else { "Invite people to an event" };
    let mut preview = letter_preview(desk, heading, &shown, Some(FILE_NAME.to_string()))?;
    preview.fields.extend(event_fields(&host.event, zone, desk.now));
    preview.fields.push(guests_shown(&host, &guests));
    let mails = host.mails(Method::Request, &shown, false)?;
    Ok(Plan {
        action: Action::SendMail(standing(desk, &shown.to)?, MailContent::Written),
        items: mails.len(),
        preview,
        job: Job::Invite(Mailing {
            app_id: desk.app_id.to_string(),
            needs_automatic: false,
            first: Some(saved_as(host.entry, std::slice::from_ref(&host.event))?),
            mails,
            told: Vec::new(),
            method: Method::Request.name(),
            after: After::Nothing,
            note: about(&title, "The invitation is for this event."),
            trouble: "The guests are saved on the event. To try again, use send_invitation with only these addresses \
                      in \"people\"."
                .to_string(),
        }),
    })
}

pub(in crate::mcp) fn cancel_invitation(desk: &Desk<'_>, mut args: Args) -> Result<Plan, Stop> {
    let id = args.required("event_id").map_err(Stop::Explain)?;
    let named = named_people(desk, &mut args)?;
    finished(args)?;
    let mut host = hosted(desk, &id)?;
    let guests = host.guests(desk);
    if guests.is_empty() {
        return explain("Nobody else is on this event. To remove it, use trash_event.");
    }
    if let Some(stranger) = named.iter().find(|person| !guests.contains(person)) {
        return explain(format!("{stranger} isn't on this event, so nothing was sent."));
    }
    let is_whole = named.is_empty();
    let to = if is_whole { guests } else { named };
    can_be_written_to(&to)?;
    let told = told::people(desk.db, &host.version())?;
    let (already, left): (Vec<String>, Vec<String>) = to.iter().cloned().partition(|person| told.contains(person));
    within_guest_limit(&to)?;
    host.set_sequence(sequence_of(&host.event) + 1);

    let zone = ics::host_tz();
    let title = title_of(&host.event);
    let opening = match is_whole {
        true => format!("{} canceled {title}.", host.me),
        false => format!("{} took you off {title}.", host.me),
    };
    let body = letter_text(opening, &host.event, &host.me, Method::Cancel, &time_line(&host.event, zone, desk.now));
    let shown = letter(&host.from, left, subject("Canceled", &host.event, zone, desk.now), body);
    let heading = if is_whole { "Cancel an event" } else { "Take people off an event" };
    let mut preview = match shown.to.is_empty() {
        true => Preview { title: heading.to_string(), fields: Vec::new(), body: None, people: Vec::new() },
        false => letter_preview(desk, heading, &shown, Some(FILE_NAME.to_string()))?,
    };
    if !already.is_empty() {
        preview.fields.push(("Already told".to_string(), already.join(", ")));
    }
    preview.fields.extend(event_fields(&host.event, zone, desk.now));
    let change = match is_whole {
        true => "Moves the event to the trash",
        false => "Takes these people off the event and keeps it",
    };
    preview.fields.push(("Calendar".to_string(), change.to_string()));
    let mails = host.mails(Method::Cancel, &shown, true)?;
    let (after, note) = match is_whole {
        true => {
            let trashed = TrashedEvent {
                calendar: host.entry.calendar,
                name: host.entry.resource.href.clone(),
                etag: host.entry.resource.etag.clone(),
                title: title.clone(),
                note: "",
            };
            (After::Trash(trashed), "The event is in the trash.")
        }
        false => {
            host.lead();
            host.remove(&to);
            let saved = saved_as(host.entry, std::slice::from_ref(&host.event))?;
            (After::Save(saved), "They are no longer on the event.")
        }
    };
    let note = match already.is_empty() {
        true => note.to_string(),
        false => format!("{note} Already told: {}.", already.join(", ")),
    };
    Ok(Plan {
        action: Action::SendMail(standing(desk, &shown.to)?, MailContent::Written),
        items: mails.len(),
        preview,
        job: Job::Invite(Mailing {
            app_id: desk.app_id.to_string(),
            needs_automatic: false,
            first: None,
            mails,
            told,
            method: Method::Cancel.name(),
            after,
            note: about(&title, note),
            trouble: "The event is still in the calendar and wasn't changed. To tell the people who are left and \
                      finish, use cancel_invitation the same way."
                .to_string(),
        }),
    })
}

fn reason_of(stop: Stop) -> String {
    match stop {
        Stop::Explain(text) | Stop::Blocked(text) | Stop::CutShort { text, .. } => text,
        Stop::Broken(error) => {
            tracing::warn!(error, "an invitation for an AI app couldn't be sent");
            "Aster couldn't send the email.".to_string()
        }
    }
}

pub(in crate::mcp) async fn deliver(
    ctx: &std::sync::Arc<JmapContext>,
    store: &CalendarStore,
    mailing: &Mailing,
    may_go_on: &(dyn Fn() -> bool + Send + Sync),
) -> Result<Answer, Stop> {
    still_allowed(may_go_on)?;
    if let Some(event) = &mailing.first {
        save(store, event).await?;
    }
    let version = mailing.after.version();
    let mut told = mailing.told.clone();
    let (mut lines, mut missed) = (Vec::new(), Vec::new());
    let mut last_reason = String::new();
    let sender = Sender { app_id: &mailing.app_id, needs_automatic: mailing.needs_automatic };
    for mail in &mailing.mails {
        let file = Attached {
            name: FILE_NAME.to_string(),
            content_type: format!("text/calendar; method={}", mailing.method),
            data: stamped(&mail.file, Utc::now().timestamp()).into_bytes(),
        };
        match send_file(ctx, sender, &mail.letter, file, may_go_on).await {
            Ok(said) => {
                lines.push(said);
                told.extend(mail.letter.to.iter().cloned());
                if let Some(version) = &version {
                    told::keep(&ctx.db, version, &told);
                }
            }
            Err(stop) => {
                missed.extend(mail.letter.to.iter().cloned());
                last_reason = reason_of(stop);
            }
        }
    }
    let is_cut_short = !missed.is_empty() && !may_go_on();
    if is_cut_short {
        last_reason = "This app's access ended or changed.".to_string();
    }
    let missed = missed.join(", ");
    let items = lines.len();
    if lines.is_empty() && !missed.is_empty() {
        return explain(format!("{last_reason} This didn't reach {missed}. {}", mailing.trouble));
    }
    if is_cut_short && mailing.after != After::Nothing {
        lines.push(format!("This didn't reach {missed}. {last_reason} {}", mailing.trouble));
        return Err(Stop::CutShort { text: lines.join("\n"), sent: items });
    }
    let finished = match &mailing.after {
        After::Nothing => Ok(()),
        After::Save(event) => save(store, event).await.map(|_| ()),
        After::Trash(event) => trash(store, event).await.map(|_| ()),
    };
    match (&finished, &version) {
        (Ok(()), Some(version)) => told::forget(&ctx.db, version),
        (Err(_), Some(version)) => {
            if let Some(etag) = mailing.version_after(store).await {
                told::keep(&ctx.db, &Version { etag: &etag, ..*version }, &told);
            }
        }
        _ => {}
    }
    lines.push(match finished {
        Ok(()) => mailing.note.shown(),
        Err(stop) => format!("The emails were sent, but the calendar wasn't updated. {}", reason_of(stop)),
    });
    if !missed.is_empty() {
        let next = match mailing.after {
            After::Nothing => mailing.trouble.as_str(),
            _ => "To tell them, use send_mail.",
        };
        lines.push(format!("This didn't reach {missed}. {last_reason} {next}"));
    }
    Ok(Answer { text: lines.join("\n"), items })
}
