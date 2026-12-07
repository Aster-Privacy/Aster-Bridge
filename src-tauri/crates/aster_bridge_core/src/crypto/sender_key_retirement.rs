//
// Aster Communications Inc.
//
// Copyright (c) 2026 Aster Communications Inc.
//
// This file is part of this project.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the AGPLv3 as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// AGPLv3 for more details.
//
// You should have received a copy of the AGPLv3
// along with this program. If not, see <https://www.gnu.org/licenses/>.
//

use serde::Deserialize;

pub const RETIREMENT_GRACE_US: i64 = 10 * 60 * 1_000_000;

#[derive(Debug, Clone, Default, Deserialize, PartialEq, Eq)]
pub struct IdentityHistoryEntry {
    #[serde(default)]
    pub kem_identity_key: String,
    #[serde(default)]
    pub first_published_at: Option<String>,
    #[serde(default)]
    pub last_published_at: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SenderKeyStanding {
    Current,
    InWindow,
    Retired,
    Undated,
    Unlisted,
    Unavailable,
}

impl SenderKeyStanding {
    pub fn confirms(self) -> bool {
        matches!(self, Self::Current | Self::InWindow)
    }

    pub fn is_retired(self) -> bool {
        matches!(self, Self::Retired | Self::Undated)
    }
}

pub fn published_at_us(value: Option<&str>) -> Option<i64> {
    let text = value.map(str::trim).filter(|text| !text.is_empty())?;
    chrono::DateTime::parse_from_rfc3339(text)
        .ok()
        .and_then(|at| at.timestamp().checked_mul(1_000_000)?.checked_add(i64::from(at.timestamp_subsec_micros())))
}

pub fn retired_at_us(identity_key: &str, entries: &[IdentityHistoryEntry]) -> Option<i64> {
    let mut last_seen: Option<i64> = None;
    for entry in entries.iter().filter(|entry| entry.kem_identity_key == identity_key) {
        let at = published_at_us(entry.last_published_at.as_deref())?;
        last_seen = Some(last_seen.map_or(at, |seen| seen.max(at)));
    }
    let last_seen = last_seen?;
    let successor = entries
        .iter()
        .filter(|entry| !entry.kem_identity_key.is_empty() && entry.kem_identity_key != identity_key)
        .filter_map(|entry| published_at_us(entry.first_published_at.as_deref()))
        .filter(|at| *at >= last_seen)
        .min();
    Some(successor.unwrap_or(last_seen))
}

pub fn first_published_at_us(identity_key: &str, entries: &[IdentityHistoryEntry]) -> Option<i64> {
    let mut first_seen: Option<i64> = None;
    for entry in entries.iter().filter(|entry| entry.kem_identity_key == identity_key) {
        let at = published_at_us(entry.first_published_at.as_deref())?;
        first_seen = Some(first_seen.map_or(at, |seen| seen.min(at)));
    }
    first_seen
}

pub fn current_standing(
    identity_key: &str,
    entries: &[IdentityHistoryEntry],
    received_at_us: Option<i64>,
) -> SenderKeyStanding {
    let Some(received_at_us) = received_at_us else {
        return SenderKeyStanding::Current;
    };
    let Some(first_seen) = first_published_at_us(identity_key, entries) else {
        return SenderKeyStanding::Current;
    };
    if received_at_us < first_seen.saturating_sub(RETIREMENT_GRACE_US) {
        SenderKeyStanding::Retired
    } else {
        SenderKeyStanding::Current
    }
}

pub fn history_standing(
    identity_key: &str,
    entries: &[IdentityHistoryEntry],
    received_at_us: Option<i64>,
) -> SenderKeyStanding {
    if !entries.iter().any(|entry| entry.kem_identity_key == identity_key) {
        return SenderKeyStanding::Unlisted;
    }
    let Some(retired_at) = retired_at_us(identity_key, entries) else {
        return SenderKeyStanding::Undated;
    };
    let Some(first_seen) = first_published_at_us(identity_key, entries) else {
        return SenderKeyStanding::Undated;
    };
    let Some(received_at_us) = received_at_us else {
        return SenderKeyStanding::Undated;
    };
    if received_at_us < first_seen.saturating_sub(RETIREMENT_GRACE_US) {
        return SenderKeyStanding::Retired;
    }
    let closes_at = retired_at.saturating_add(RETIREMENT_GRACE_US);
    if received_at_us <= closes_at {
        SenderKeyStanding::InWindow
    } else {
        SenderKeyStanding::Retired
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const OLD_KEY: &str = "b2xkLWtleQ==";
    const NEW_KEY: &str = "bmV3LWtleQ==";
    const NEWER_KEY: &str = "bmV3ZXIta2V5";
    const OLD_LAST: i64 = 1_790_000_000_000_000;
    const NEW_FIRST: i64 = OLD_LAST + 7_200_000_000;
    const DAY: i64 = 86_400_000_000;

    fn at(epoch_us: i64) -> Option<String> {
        chrono::DateTime::from_timestamp_micros(epoch_us).map(|at| at.to_rfc3339())
    }

    fn entry(key: &str, first: Option<String>, last: Option<String>) -> IdentityHistoryEntry {
        IdentityHistoryEntry { kem_identity_key: key.to_string(), first_published_at: first, last_published_at: last }
    }

    fn history() -> Vec<IdentityHistoryEntry> {
        vec![
            entry(NEWER_KEY, at(NEW_FIRST + DAY), at(NEW_FIRST + 2 * DAY)),
            entry(NEW_KEY, at(NEW_FIRST), at(NEW_FIRST + DAY)),
            entry(OLD_KEY, at(OLD_LAST - DAY), at(OLD_LAST)),
        ]
    }

    #[test]
    fn server_timestamps_parse_with_either_offset_form_and_keep_microseconds() {
        assert_eq!(published_at_us(Some("2026-09-21T14:13:20.123456+00:00")), Some(1_790_000_000_123_456));
        assert_eq!(published_at_us(Some("2026-09-21T14:13:20.123456Z")), Some(1_790_000_000_123_456));
        assert_eq!(published_at_us(Some("2026-09-21T16:13:20+02:00")), Some(OLD_LAST));
        assert_eq!(published_at_us(Some("yesterday")), None);
        assert_eq!(published_at_us(Some("")), None);
        assert_eq!(published_at_us(None), None);
    }

    #[test]
    fn a_key_retires_when_its_next_successor_is_first_published() {
        assert_eq!(retired_at_us(OLD_KEY, &history()), Some(NEW_FIRST));
        assert_eq!(retired_at_us(NEW_KEY, &history()), Some(NEW_FIRST + DAY));
    }

    #[test]
    fn a_key_with_no_later_successor_retires_at_its_last_publication() {
        let alone = vec![entry(OLD_KEY, at(OLD_LAST - 1), at(OLD_LAST))];
        assert_eq!(retired_at_us(OLD_KEY, &alone), Some(OLD_LAST));
    }

    #[test]
    fn a_history_key_confirms_only_until_its_retirement_plus_the_grace() {
        let history = history();
        assert_eq!(history_standing(OLD_KEY, &history, Some(OLD_LAST - 1)), SenderKeyStanding::InWindow);
        assert_eq!(
            history_standing(OLD_KEY, &history, Some(NEW_FIRST + RETIREMENT_GRACE_US)),
            SenderKeyStanding::InWindow
        );
        assert_eq!(
            history_standing(OLD_KEY, &history, Some(NEW_FIRST + RETIREMENT_GRACE_US + 1)),
            SenderKeyStanding::Retired
        );
    }

    #[test]
    fn a_missing_receive_time_or_publication_time_is_undated_and_never_confirms() {
        let undated = vec![entry(NEW_KEY, at(NEW_FIRST), at(NEW_FIRST)), entry(OLD_KEY, at(OLD_LAST - 1), None)];
        assert_eq!(history_standing(OLD_KEY, &history(), None), SenderKeyStanding::Undated);
        assert_eq!(history_standing(OLD_KEY, &undated, Some(OLD_LAST)), SenderKeyStanding::Undated);
        assert!(!SenderKeyStanding::Undated.confirms());
        assert!(SenderKeyStanding::Undated.is_retired());
    }

    #[test]
    fn a_key_the_history_does_not_list_is_unlisted() {
        assert_eq!(history_standing("b3RoZXI=", &history(), Some(OLD_LAST)), SenderKeyStanding::Unlisted);
        assert_eq!(history_standing(OLD_KEY, &[], Some(OLD_LAST)), SenderKeyStanding::Unlisted);
    }

    #[test]
    fn only_the_current_key_and_an_in_window_history_key_confirm() {
        use SenderKeyStanding::*;
        let all = [Current, InWindow, Retired, Undated, Unlisted, Unavailable];
        assert_eq!(all.iter().copied().filter(|s| s.confirms()).collect::<Vec<_>>(), vec![Current, InWindow]);
        assert_eq!(all.iter().copied().filter(|s| s.is_retired()).collect::<Vec<_>>(), vec![Retired, Undated]);
    }

    #[test]
    fn a_key_confirms_from_ten_minutes_before_its_first_publication() {
        let first = OLD_LAST - DAY;
        let opens = first - RETIREMENT_GRACE_US;
        assert_eq!(history_standing(OLD_KEY, &history(), Some(opens)), SenderKeyStanding::InWindow);
        assert_eq!(history_standing(OLD_KEY, &history(), Some(first)), SenderKeyStanding::InWindow);
        assert_eq!(history_standing(OLD_KEY, &history(), Some(opens - 1)), SenderKeyStanding::Retired);
        assert_eq!(history_standing(OLD_KEY, &history(), Some(first - DAY)), SenderKeyStanding::Retired);
    }

    #[test]
    fn a_republished_key_opens_from_its_earliest_first_publication() {
        let mut entries = history();
        entries.push(entry(OLD_KEY, at(OLD_LAST - 3 * DAY), at(OLD_LAST - 2 * DAY)));
        let opens = OLD_LAST - 3 * DAY - RETIREMENT_GRACE_US;
        assert_eq!(history_standing(OLD_KEY, &entries, Some(opens)), SenderKeyStanding::InWindow);
        assert_eq!(history_standing(OLD_KEY, &entries, Some(opens - 1)), SenderKeyStanding::Retired);
    }

    #[test]
    fn an_unreadable_first_publication_of_the_key_is_undated() {
        for first in [None, Some("yesterday".to_string())] {
            let mut entries = history();
            entries.push(entry(OLD_KEY, first, at(OLD_LAST - DAY)));
            assert_eq!(history_standing(OLD_KEY, &entries, Some(OLD_LAST - 1)), SenderKeyStanding::Undated);
        }
    }

    #[test]
    fn an_unreadable_successor_first_publication_is_skipped() {
        let entries = vec![
            entry(NEW_KEY, Some("not a date".to_string()), at(NEW_FIRST + DAY)),
            entry(NEWER_KEY, at(NEW_FIRST), at(NEW_FIRST + DAY)),
            entry(OLD_KEY, at(OLD_LAST - DAY), at(OLD_LAST)),
        ];
        assert_eq!(retired_at_us(OLD_KEY, &entries), Some(NEW_FIRST));
        assert_eq!(history_standing(OLD_KEY, &entries, Some(NEW_FIRST + RETIREMENT_GRACE_US)), SenderKeyStanding::InWindow);
        assert_eq!(history_standing(OLD_KEY, &entries, Some(NEW_FIRST + RETIREMENT_GRACE_US + 1)), SenderKeyStanding::Retired);
    }

    #[test]
    fn a_current_key_is_retired_for_mail_received_before_it_was_first_published() {
        let entries = history();
        let opens_at = NEW_FIRST + DAY - RETIREMENT_GRACE_US;
        assert_eq!(current_standing(NEWER_KEY, &entries, Some(opens_at)), SenderKeyStanding::Current);
        assert_eq!(current_standing(NEWER_KEY, &entries, Some(opens_at - 1)), SenderKeyStanding::Retired);
        assert_eq!(current_standing(NEWER_KEY, &entries, Some(NEW_FIRST + 3 * DAY)), SenderKeyStanding::Current);
        assert_eq!(current_standing(NEWER_KEY, &entries, None), SenderKeyStanding::Current);
    }

    #[test]
    fn a_current_key_without_a_readable_first_publication_stays_current() {
        assert_eq!(current_standing(NEWER_KEY, &[], Some(0)), SenderKeyStanding::Current);
        let unreadable = vec![entry(NEWER_KEY, Some("not a time".to_string()), None)];
        assert_eq!(current_standing(NEWER_KEY, &unreadable, Some(0)), SenderKeyStanding::Current);
        let missing = vec![entry(NEWER_KEY, None, None)];
        assert_eq!(current_standing(NEWER_KEY, &missing, Some(0)), SenderKeyStanding::Current);
        assert_eq!(current_standing(NEWER_KEY, &history(), Some(i64::MIN)), SenderKeyStanding::Retired);
    }
}
