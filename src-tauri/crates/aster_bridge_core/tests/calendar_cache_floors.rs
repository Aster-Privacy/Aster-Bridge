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

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use serde_json::{json, Value};
use uuid::Uuid;
use zeroize::Zeroizing;

use aster_bridge_core::calendar::api::EventRow;
use aster_bridge_core::calendar::cache::{decode_event_rows, CalendarCache, RowDecode};
use aster_bridge_core::calendar::codec::{encode_payload, BlobMap};
use aster_bridge_core::calendar::codec_ics::IcsCodec;
use aster_bridge_core::calendar::crypto::{blob_format, encrypt_blob, Binding};
use aster_bridge_core::calendar::keys::{calendar_pq_secret, CalendarKeyring};
use aster_bridge_core::crypto::account_key::{AccountKey, AccountKeyring};

fn accounts() -> AccountKeyring {
    let key: AccountKey = Zeroizing::new([9u8; 32]);
    AccountKeyring {
        current: Some(key.clone()),
        all: vec![key],
    }
}

fn v3_ring() -> CalendarKeyring {
    let secret = calendar_pq_secret(None, Some(&STANDARD.encode([1u8; 64]))).unwrap();
    CalendarKeyring::from_parts(&accounts(), &[secret])
}

fn v2_ring() -> CalendarKeyring {
    CalendarKeyring::from_parts(&accounts(), &[])
}

fn cal() -> Uuid {
    Uuid::from_u128(0xc0)
}

fn event() -> Uuid {
    Uuid::from_u128(0xe1)
}

fn blob(title: &str, rev_at: i64) -> BlobMap {
    json!({
        "uid": "replay-uid",
        "title": title,
        "description": "",
        "location": "",
        "starts_at": "2026-12-01T09:00:00Z",
        "ends_at": "2026-12-01T10:00:00Z",
        "is_all_day": false,
        "status": "confirmed",
        "attendees": [],
        "tags": [],
        "reminder_minutes": null,
        "availability": "busy",
        "visibility": "default",
        "conference_url": "",
        "sequence": 0,
        "organizer_email": null,
        "recurrence": null,
        "recurrence_exceptions": [],
        "rev_at": rev_at
    })
    .as_object()
    .unwrap()
    .clone()
}

fn row(ring: &CalendarKeyring, title: &str, rev_at: i64, version: i64) -> EventRow {
    let sealed = encrypt_blob(ring, &encode_payload(&blob(title, rev_at)), &Binding::event(cal(), event()), None).unwrap();
    EventRow {
        id: event(),
        calendar_id: cal(),
        encrypted_blob: Some(sealed.encrypted_blob),
        blob_nonce: Some(sealed.blob_nonce),
        created_at: Some("2026-11-20T10:00:00Z".to_string()),
        updated_at: "2026-11-20T10:00:00Z".to_string(),
        version,
        deleted: false,
    }
}

fn apply(cache: &mut CalendarCache, ring: &CalendarKeyring, rows: Vec<EventRow>) {
    let (mut upserts, deletes, _) = cache.split_event_rows(rows);
    decode_event_rows(ring, &IcsCodec, &mut upserts);
    cache.apply_events(upserts, &deletes);
}

fn title(cache: &CalendarCache, ring: &CalendarKeyring) -> String {
    let opened = cache.row(&event()).unwrap().open(ring).unwrap();
    opened.get("title").and_then(Value::as_str).unwrap().to_string()
}

#[test]
fn a_v2_blob_never_replaces_a_v3_event() {
    let ring = v3_ring();
    let mut cache = CalendarCache::new();
    apply(&mut cache, &ring, vec![row(&ring, "current", 2_000, 2)]);
    assert_eq!(blob_format(&cache.row(&event()).unwrap().encrypted_blob), Some(3));
    assert_eq!(title(&cache, &ring), "current");

    let replay = row(&v2_ring(), "stale v2", 1_000, 3);
    apply(&mut cache, &ring, vec![replay]);

    let cached = cache.row(&event()).unwrap();
    assert_eq!(
        blob_format(&cached.encrypted_blob),
        Some(3),
        "a v2 blob for an event already seen as v3 was accepted (title now {:?})",
        title(&cache, &ring)
    );
}

#[test]
fn an_older_revision_never_replaces_a_newer_event() {
    let ring = v3_ring();
    let mut cache = CalendarCache::new();
    apply(&mut cache, &ring, vec![row(&ring, "current", 2_000, 2)]);

    let replay = row(&ring, "stale rev", 1_000, 3);
    apply(&mut cache, &ring, vec![replay]);

    let revision = match &cache.row(&event()).unwrap().decode {
        RowDecode::Indexed { revision, .. } => *revision,
        other => panic!("unexpected decode state {:?}", other),
    };
    assert_eq!(
        revision,
        2_000,
        "an older-revision blob replaced the newer one (title now {:?})",
        title(&cache, &ring)
    );
}
