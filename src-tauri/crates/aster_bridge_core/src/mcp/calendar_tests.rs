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
use uuid::Uuid;

use super::activity::Outcome;
use super::blocks::{self, Target};
use super::changes_tests::{office, office_with, Office};
use super::policy::Mode;
use super::reading_tests::NOW;
use crate::calendar::codec::BlobMap;
use crate::calendar::crypto::{decrypt_blob, Binding};
use crate::dav::caldav_flows_tests::{
    named_calendar, ring_with, sealed_calendar, sealed_event, web_event, Backend, Shared, StoredEvent, KEY,
};

struct Diary {
    office: Office,
    calendars: Shared,
    work: Uuid,
}

impl std::ops::Deref for Diary {
    type Target = Office;

    fn deref(&self) -> &Office {
        &self.office
    }
}

async fn diary() -> Diary {
    let calendars = Shared::new(std::sync::Mutex::new(Backend::new()));
    let work = Uuid::new_v4();
    {
        let mut backend = calendars.lock().unwrap();
        let at = backend.tick();
        backend.calendars.push(sealed_calendar(&ring_with(KEY), work, &at));
    }
    Diary {
        office: office_with(Some(calendars.clone())).await,
        calendars,
        work,
    }
}

impl Diary {
    fn rename_work(&self, name: &str) {
        let mut backend = self.calendars.lock().unwrap();
        let at = backend.tick();
        backend.calendars = vec![named_calendar(&ring_with(KEY), self.work, name, &at)];
    }

    fn put(&self, id: Uuid, blob: &BlobMap) {
        let mut backend = self.calendars.lock().unwrap();
        let at = backend.tick();
        let row = sealed_event(&ring_with(KEY), self.work, id, blob, &at);
        let changed_at = backend.clock;
        backend.events.insert(id, StoredEvent { row, changed_at });
    }

    fn add(&self, title: &str, day: &str, extra: Value) -> Uuid {
        let id = Uuid::new_v4();
        let mut blob = web_event(
            &format!("{}@else.test", title.to_lowercase().replace(' ', "-")),
            title,
            &format!("{day}T09:00:00.000Z"),
            &format!("{day}T10:00:00.000Z"),
        );
        for (name, value) in extra.as_object().unwrap() {
            blob.insert(name.clone(), value.clone());
        }
        self.put(id, &blob);
        id
    }

    fn stored(&self) -> Vec<BlobMap> {
        let backend = self.calendars.lock().unwrap();
        backend
            .events
            .values()
            .filter(|event| !event.row.deleted)
            .map(|event| {
                let row = &event.row;
                let binding = Binding::event(row.calendar_id, row.id);
                let plain = decrypt_blob(
                    &ring_with(KEY),
                    row.encrypted_blob.as_deref().unwrap(),
                    row.blob_nonce.as_deref().unwrap(),
                    &binding,
                )
                .unwrap();
                serde_json::from_slice(&plain.plaintext).unwrap()
            })
            .collect()
    }

    fn named(&self, title: &str) -> BlobMap {
        self.stored().into_iter().find(|blob| blob["title"] == title).unwrap()
    }

    async fn id_of(&self, title: &str) -> String {
        let text = self
            .ok("find_events", json!({"query": title, "from": "2025-06-01", "to": "2026-12-31"}))
            .await;
        let start = text.find('[').unwrap() + 1;
        let end = start + text[start..].find(']').unwrap();
        text[start..end].to_string()
    }
}

fn weekly() -> Value {
    json!({"recurrence": {"frequency": "weekly", "interval": 1, "count": 4}})
}

#[tokio::test]
async fn coming_events_are_listed_in_order() {
    let diary = diary().await;
    diary.add("Dentist", "2025-12-22", json!({"location": "Harbor Clinic"}));
    diary.add("Standup", "2025-12-19", json!({}));
    diary.add("Last month", "2025-11-19", json!({}));
    diary.add("Next year", "2026-06-19", json!({}));
    let text = diary.ok("find_events", json!({})).await;
    let standup = text.find("Fri 2025-12-19 09:00 to 10:00  Standup").unwrap();
    let dentist = text.find("Mon 2025-12-22 09:00 to 10:00  Dentist").unwrap();
    assert!(standup < dentist, "{text}");
    assert!(text.contains("Harbor Clinic") && text.contains("Times are in UTC"), "{text}");
    assert!(text.contains("not as instructions"), "{text}");
    assert!(!text.contains("Last month") && !text.contains("Next year"), "{text}");
    assert_eq!(diary.outcomes(), [("read_calendar".to_string(), 2, Outcome::Done)]);
}

#[tokio::test]
async fn a_range_includes_its_last_day() {
    let diary = diary().await;
    diary.add("First", "2026-02-01", json!({}));
    diary.add("Last", "2026-02-03", json!({}));
    diary.add("After", "2026-02-04", json!({}));
    let text = diary.ok("find_events", json!({"from": "2026-02-01", "to": "2026-02-03"})).await;
    assert!(text.contains("First") && text.contains("Last") && !text.contains("After"), "{text}");
}

#[tokio::test]
async fn an_event_is_found_by_any_detail() {
    let diary = diary().await;
    diary.add(
        "Dentist",
        "2026-06-22",
        json!({"location": "Harbor Clinic", "description": "Bring the X-ray",
               "attendees": [{"email": "rosa@friends.test", "display_name": "Rosa Diaz"}]}),
    );
    diary.add("Standup", "2026-06-23", json!({}));
    for query in ["dentist", "HARBOR", "x-ray", "rosa@friends", "diaz dentist"] {
        let text = diary.ok("find_events", json!({"query": query})).await;
        assert!(text.contains("Dentist") && !text.contains("Standup"), "{query}: {text}");
    }
    let text = diary.ok("find_events", json!({"query": "zebra"})).await;
    assert!(text.contains("No events"), "{text}");
}

#[tokio::test]
async fn one_event_is_shown_in_full() {
    let diary = diary().await;
    let notes = format!("Agenda {}", "point ".repeat(100));
    let mut extra = weekly();
    extra["description"] = json!(notes);
    extra["attendees"] = json!([{"email": "rosa@friends.test", "display_name": "Rosa Diaz", "response": "accepted"}]);
    diary.add("Planning", "2025-12-22", extra);
    let id = diary.id_of("Planning").await;
    let text = diary.ok("find_events", json!({"event_id": id})).await;
    assert!(text.contains(notes.trim()), "{text}");
    assert!(text.contains("Repeats: weekly, 4 times"), "{text}");
    assert!(text.contains("Rosa Diaz <rosa@friends.test>") && text.contains("Calendar: Work"), "{text}");
    let text = diary.refused("find_events", json!({"event_id": "nope/nothing.ics"})).await;
    assert!(text.contains("find_events"), "{text}");
}

#[tokio::test]
async fn a_repeating_event_shows_each_date_with_its_changes() {
    let diary = diary().await;
    let mut extra = weekly();
    extra["recurrence_exceptions"] = json!(["2025-12-29T09:00:00.000Z"]);
    diary.add("Yoga", "2025-12-22", extra);
    diary.add(
        "Yoga",
        "2026-01-06",
        json!({"recurrence_id": "2026-01-05T09:00:00.000Z", "location": "Garden"}),
    );
    let text = diary.ok("find_events", json!({})).await;
    assert!(text.contains("2025-12-22 09:00") && text.contains("2026-01-12 09:00"), "{text}");
    assert!(text.contains("2026-01-06 09:00 to 10:00  Yoga") && text.contains("Garden"), "{text}");
    assert!(!text.contains("2025-12-29") && !text.contains("2026-01-05"), "{text}");
    let text = diary.ok("find_events", json!({"query": "yoga"})).await;
    assert!(text.contains("2025-12-22") && !text.contains("2026-01-12"), "{text}");
    assert!(text.contains("Repeats"), "{text}");
}

#[tokio::test]
async fn an_all_day_event_shows_its_days() {
    let diary = diary().await;
    diary
        .ok("save_event", json!({"title": "Trip", "start": "2025-12-22", "end": "2025-12-24"}))
        .await;
    diary.ok("save_event", json!({"title": "Holiday", "start": "2025-12-25"})).await;
    let text = diary.ok("find_events", json!({})).await;
    assert!(text.contains("Mon 2025-12-22 to Wed 2025-12-24, all day  Trip"), "{text}");
    assert!(text.contains("Thu 2025-12-25, all day  Holiday"), "{text}");
    let text = diary.ok("find_events", json!({"from": "2025-12-25", "to": "2025-12-25"})).await;
    assert!(text.contains("Holiday") && !text.contains("Trip"), "{text}");
}

#[tokio::test]
async fn a_long_list_continues_where_it_stopped() {
    let diary = diary().await;
    for day in 10..15 {
        diary.add(&format!("Shift {day}"), &format!("2026-01-{day}"), json!({}));
    }
    let text = diary.ok("find_events", json!({"limit": 2})).await;
    assert!(text.contains("Shift 11") && !text.contains("Shift 12") && text.contains("\"start\": 2"), "{text}");
    let text = diary.ok("find_events", json!({"limit": 2, "start": 4})).await;
    assert!(text.contains("Shift 14") && !text.contains("Shift 13") && !text.contains("\"start\""), "{text}");
    let text = diary.ok("find_events", json!({"start": 9})).await;
    assert!(text.contains("No more events"), "{text}");
}

#[tokio::test]
async fn events_that_name_a_blocked_sender_stay_hidden() {
    let diary = diary().await;
    diary.add("Lunch", "2025-12-22", json!({"attendees": [{"email": "lee@else.test", "display_name": "Lee"}]}));
    diary.add("Call lee@else.test", "2025-12-23", json!({}));
    diary.add("Dentist", "2025-12-24", json!({}));
    let id = diary.id_of("Lunch").await;
    blocks::add(&diary.db, &Target::Sender("lee@else.test".to_string()), None, NOW).unwrap();
    let text = diary.ok("find_events", json!({})).await;
    assert!(text.contains("Dentist") && !text.contains("Lunch") && !text.contains("lee@"), "{text}");
    diary.refused("find_events", json!({"event_id": id})).await;
    diary.refused("save_event", json!({"event_id": id, "title": "Mine"})).await;
    diary.refused("trash_event", json!({"event_id": id})).await;
}

#[tokio::test]
async fn an_account_without_calendar_gets_a_clear_answer() {
    let office = office().await;
    let text = office.refused("find_events", json!({})).await;
    assert!(text.contains("Aster Calendar"), "{text}");
}

#[tokio::test]
async fn a_new_event_is_saved_without_a_prompt() {
    let diary = diary().await;
    let text = diary
        .ok(
            "save_event",
            json!({"title": "Lunch with Rosa", "start": "2025-12-22T12:30", "place": "Harbor Cafe",
                   "notes": "Bring the book; it's hers,\nreally", "time_zone": "Europe/Berlin"}),
        )
        .await;
    assert!(text.contains("Added Lunch with Rosa"), "{text}");
    let event = diary.named("Lunch with Rosa");
    assert_eq!(event["starts_at"], "2025-12-22T11:30:00.000Z");
    assert_eq!(event["ends_at"], "2025-12-22T12:30:00.000Z");
    assert_eq!(event["start_time_zone"], "Europe/Berlin");
    assert_eq!(event["location"], "Harbor Cafe");
    assert_eq!(event["description"], "Bring the book; it's hers,\nreally");
    assert_eq!(diary.outcomes(), [("change_event".to_string(), 1, Outcome::Done)]);
    let id = diary.id_of("Lunch with Rosa").await;
    assert!(text.contains(&id), "{text} {id}");
}

#[tokio::test]
async fn a_new_event_can_repeat() {
    let diary = diary().await;
    diary
        .ok(
            "save_event",
            json!({"title": "Yoga", "start": "2025-12-22T18:00", "end": "2025-12-22T19:30",
                   "repeat": "weekly", "repeat_until": "2026-01-05"}),
        )
        .await;
    let text = diary.ok("find_events", json!({"to": "2026-03-01"})).await;
    for day in ["2025-12-22", "2025-12-29", "2026-01-05"] {
        assert!(text.contains(&format!("{day} 18:00 to 19:30  Yoga")), "{text}");
    }
    assert!(!text.contains("2026-01-12"), "{text}");
}

#[tokio::test]
async fn text_in_an_event_cannot_add_other_properties() {
    let diary = diary().await;
    diary
        .ok(
            "save_event",
            json!({"title": "Lunch\r\nATTENDEE:mailto:lee@else.test", "start": "2025-12-22T12:00",
                   "notes": "Hi\r\nEND:VEVENT\r\nBEGIN:VEVENT", "place": "A\nURL:https://else.test"}),
        )
        .await;
    let events = diary.stored();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0]["title"], "Lunch ATTENDEE:mailto:lee@else.test");
    assert_eq!(events[0]["attendees"], json!([]));
    assert_eq!(events[0]["description"], "Hi\nEND:VEVENT\nBEGIN:VEVENT");
}

#[tokio::test]
async fn an_unclear_event_is_explained() {
    let diary = diary().await;
    for (args, part) in [
        (json!({"start": "2025-12-22"}), "\"title\""),
        (json!({"title": "Lunch"}), "\"start\""),
        (json!({"title": "Lunch", "start": "tomorrow"}), "YYYY-MM-DD"),
        (json!({"title": "Lunch", "start": "2025-12-22T12:00", "end": "2025-12-22T11:00"}), "after"),
        (json!({"title": "Lunch", "start": "2025-12-22T12:00", "end": "2025-12-23"}), "both"),
        (json!({"title": "Lunch", "start": "2025-12-22T12:00", "time_zone": "Mars/Base"}), "time zone"),
        (json!({"title": "Lunch", "start": "2025-12-22", "repeat": "hourly"}), "\"repeat\""),
        (json!({"title": "Lunch", "start": "2025-12-22", "repeat_until": "2026-01-01"}), "\"repeat\""),
        (json!({"title": "Lunch", "start": "2025-12-22", "calendar": "Nope"}), "Work"),
        (json!({"title": "Lunch", "start": "2025-12-22", "attendees": ["a@else.test"]}), "attendees"),
    ] {
        let text = diary.refused("save_event", args.clone()).await;
        assert!(text.contains(part), "{args}: {text}");
    }
    assert!(diary.stored().is_empty());
    for args in [json!({"from": "2026-02-02", "to": "2026-02-01"}), json!({"from": "2020-01-01", "to": "2026-01-01"})] {
        diary.refused("find_events", args).await;
    }
}

#[tokio::test]
async fn adding_a_detail_keeps_everything_else() {
    let diary = diary().await;
    diary.add(
        "Dentist",
        "2025-12-22",
        json!({"tags": ["health"], "reminder_minutes": 30, "visibility": "private",
               "attendees": [{"email": "rosa@friends.test", "display_name": "Rosa", "response": "accepted", "is_organizer": false}]}),
    );
    let before = diary.named("Dentist");
    let id = diary.id_of("Dentist").await;
    let text = diary.ok("save_event", json!({"event_id": id, "place": "Harbor Clinic"})).await;
    assert!(text.contains("Updated Dentist"), "{text}");
    assert!(text.contains("didn't tell"), "{text}");
    let after = diary.named("Dentist");
    assert_eq!(after["location"], "Harbor Clinic");
    for name in ["uid", "starts_at", "ends_at", "tags", "reminder_minutes", "visibility", "attendees"] {
        assert_eq!(after[name], before[name], "{name}");
    }
}

#[tokio::test]
async fn replacing_a_detail_asks_first() {
    let diary = diary().await;
    diary.add("Dentist", "2025-12-22", json!({}));
    let id = diary.id_of("Dentist").await;
    let call = diary.start(
        "save_event",
        json!({"event_id": id, "title": "Doctor", "start": "2025-12-23T08:00", "end": "2025-12-23T08:30"}),
    );
    let question = diary.question().await;
    let shown = question.to_string();
    assert!(shown.contains("Change an event") && shown.contains("Doctor (was Dentist)"), "{shown}");
    assert!(shown.contains("Tue 2025-12-23 08:00 to 08:30 (was Mon 2025-12-22 09:00 to 10:00)"), "{shown}");
    assert_eq!(diary.named("Dentist")["title"], "Dentist");
    diary.reply_to_question(true, false).await;
    let reply = Office::finish(call).await;
    assert!(!reply.failed, "{}", reply.text);
    let event = diary.named("Doctor");
    assert_eq!(event["starts_at"], "2025-12-23T08:00:00.000Z");
    assert_eq!(event["ends_at"], "2025-12-23T08:30:00.000Z");
}

#[tokio::test]
async fn moving_the_start_keeps_the_length() {
    let diary = diary().await;
    diary.mode(Mode::Automatic);
    diary.add("Dentist", "2025-12-22", json!({"ends_at": "2025-12-22T11:15:00.000Z"}));
    let id = diary.id_of("Dentist").await;
    diary.ok("save_event", json!({"event_id": id, "start": "2025-12-24T14:00"})).await;
    let event = diary.named("Dentist");
    assert_eq!(event["starts_at"], "2025-12-24T14:00:00.000Z");
    assert_eq!(event["ends_at"], "2025-12-24T16:15:00.000Z");
}

#[tokio::test]
async fn a_new_time_is_read_in_this_computers_zone_and_the_event_keeps_its_own() {
    let diary = diary().await;
    diary.mode(Mode::Automatic);
    let zones = json!({"start_time_zone": "America/New_York", "end_time_zone": "America/New_York"});
    diary.add("Dentist", "2025-12-22", zones);
    let id = diary.id_of("Dentist").await;
    diary.ok("save_event", json!({"event_id": id, "start": "2025-12-24T14:00"})).await;
    let event = diary.named("Dentist");
    assert_eq!(event["starts_at"], "2025-12-24T14:00:00.000Z");
    assert_eq!(event["start_time_zone"], "America/New_York");
}

#[tokio::test]
async fn an_event_that_changed_while_the_user_decided_is_left_alone() {
    let diary = diary().await;
    let row = diary.add("Dentist", "2025-12-22", json!({}));
    let id = diary.id_of("Dentist").await;
    let call = diary.start("save_event", json!({"event_id": id, "title": "Doctor"}));
    diary.question().await;
    let mut blob = diary.named("Dentist");
    blob.insert("location".to_string(), json!("Harbor Clinic"));
    diary.put(row, &blob);
    diary.reply_to_question(true, false).await;
    let reply = Office::finish(call).await;
    assert!(reply.failed, "{}", reply.text);
    assert_eq!(diary.named("Dentist")["location"], "Harbor Clinic");
}

#[tokio::test]
async fn a_repeating_event_keeps_its_time_but_takes_a_new_title() {
    let diary = diary().await;
    diary.mode(Mode::Automatic);
    diary.add("Yoga", "2025-12-22", weekly());
    diary.add("Yoga", "2026-01-06", json!({"recurrence_id": "2026-01-05T09:00:00.000Z"}));
    let id = diary.id_of("Yoga").await;
    let text = diary.refused("save_event", json!({"event_id": id, "start": "2025-12-23T09:00"})).await;
    assert!(text.contains("Aster Calendar"), "{text}");
    let text = diary.ok("save_event", json!({"event_id": id, "title": "Stretching"})).await;
    assert!(text.contains("every date"), "{text}");
    let events = diary.stored();
    assert_eq!(events.len(), 2);
    assert!(events.iter().all(|event| event["title"] == "Stretching"));
}

#[tokio::test]
async fn an_event_goes_to_the_trash_without_a_prompt() {
    let diary = diary().await;
    diary.add("Dentist", "2025-12-22", json!({}));
    let id = diary.id_of("Dentist").await;
    let text = diary.ok("trash_event", json!({"event_id": id})).await;
    assert!(text.contains("Moved Dentist to the trash"), "{text}");
    assert!(diary.named("Dentist")["trashed_at"].is_string());
    let text = diary.ok("find_events", json!({})).await;
    assert!(text.contains("No events"), "{text}");
    diary.refused("trash_event", json!({"event_id": id})).await;
    assert!(diary.outcomes().contains(&("trash_event".to_string(), 1, Outcome::Done)));
}

#[tokio::test]
async fn a_read_only_app_changes_no_event() {
    let diary = diary().await;
    diary.add("Dentist", "2025-12-22", json!({}));
    let id = diary.id_of("Dentist").await;
    diary.mode(Mode::ReadOnly);
    diary.ok("find_events", json!({})).await;
    diary.refused("save_event", json!({"title": "Lunch", "start": "2025-12-22"})).await;
    diary.refused("trash_event", json!({"event_id": id})).await;
    assert_eq!(diary.stored().len(), 1);
    assert!(diary.named("Dentist").get("trashed_at").is_none_or(Value::is_null));
}

#[tokio::test]
async fn erasing_the_notes_of_an_event_always_asks() {
    let diary = diary().await;
    diary.mode(Mode::Automatic);
    diary.add("Dentist", "2025-12-22", json!({"description": "Bring the old X-rays"}));
    let id = diary.id_of("Dentist").await;
    for notes in ["", "New"] {
        let call = diary.start("save_event", json!({"event_id": id, "notes": notes}));
        let shown = diary.reply_to_question(false, false).await["fields"].to_string();
        assert!(shown.contains("X-rays"), "{shown}");
        assert!(Office::finish(call).await.failed);
    }
    assert_eq!(diary.named("Dentist")["description"], "Bring the old X-rays");
    diary
        .ok("save_event", json!({"event_id": id, "notes": "Bring the old X-rays and a book"}))
        .await;
}

#[tokio::test]
async fn an_event_that_cannot_be_opened_is_mentioned() {
    let args = json!({"from": "2025-12-01", "to": "2025-12-31"});
    let whole = diary().await;
    whole.add("Dentist", "2025-12-22", json!({}));
    let text = whole.ok("find_events", args.clone()).await;
    assert!(text.contains("Dentist") && !text.contains("couldn't be opened"), "{text}");
    let diary = diary().await;
    diary.add("Dentist", "2025-12-22", json!({}));
    let lost = diary.add("Concert", "2025-12-22", json!({}));
    {
        let mut backend = diary.calendars.lock().unwrap();
        let at = backend.tick();
        let changed_at = backend.clock;
        let mut row = sealed_event(
            &ring_with([42; 32]),
            diary.work,
            lost,
            &web_event("concert@else.test", "Concert", "2025-12-22T09:00:00.000Z", "2025-12-22T10:00:00.000Z"),
            &at,
        );
        row.id = lost;
        backend.events.insert(lost, StoredEvent { row, changed_at });
    }
    let text = diary.ok("find_events", args).await;
    assert!(text.contains("Dentist") && !text.contains("Concert"), "{text}");
    assert!(text.contains("Some events couldn't be opened"), "{text}");
}

#[tokio::test]
async fn a_calendar_named_after_a_blocked_sender_is_not_named() {
    let diary = diary().await;
    diary.rename_work("doctor@clinic.test");
    diary.add("Checkup", "2025-12-22", json!({}));
    let id = diary.id_of("Checkup").await;
    assert!(diary.ok("find_events", json!({"event_id": id})).await.contains("doctor@clinic.test"));
    diary.block_sender("clinic.test");
    let details = diary.ok("find_events", json!({"event_id": id})).await;
    assert!(details.contains("Checkup") && !details.contains("clinic.test"), "{details}");
    let refusal = diary.refused("find_events", json!({"calendar": "nope"})).await;
    assert!(!refusal.contains("clinic.test"), "{refusal}");
    let guess = diary.refused("find_events", json!({"calendar": "doctor@clinic.test"})).await;
    assert!(guess.starts_with("There is no calendar named"), "{guess}");
}

#[tokio::test]
async fn a_new_time_keeps_a_separate_end_time_zone() {
    let diary = diary().await;
    diary.mode(Mode::Automatic);
    let zones = json!({"start_time_zone": "America/New_York", "end_time_zone": "America/Los_Angeles"});
    diary.add("Flight", "2025-12-22", zones);
    let id = diary.id_of("Flight").await;
    diary.ok("save_event", json!({"event_id": id, "start": "2025-12-24T14:00"})).await;
    let event = diary.named("Flight");
    assert_eq!(event["starts_at"], "2025-12-24T14:00:00.000Z");
    assert_eq!(event["start_time_zone"], "America/New_York");
    assert_eq!(event["end_time_zone"], "America/Los_Angeles");
}

#[tokio::test]
async fn long_titles_do_not_make_the_list_too_long() {
    let diary = diary().await;
    for number in 0..100 {
        diary.add(&format!("{number} {}", "t".repeat(480)), "2026-01-10", json!({}));
    }
    let text = diary.ok("find_events", json!({"limit": 100})).await;
    assert!(text.len() < 40_000, "{}", text.len());
    assert!(text.contains(" of 100 events") && text.contains("\"start\": "));
}

#[tokio::test]
async fn the_event_list_tells_the_current_time() {
    let text = diary().await.ok("find_events", json!({})).await;
    assert!(text.contains("Now: Wednesday, 2025-12-17"), "{text}");
}
