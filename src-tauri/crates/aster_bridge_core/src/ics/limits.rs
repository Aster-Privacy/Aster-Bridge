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
pub(crate) const MAX_BODY_BYTES: usize = 524_288;
pub(crate) const MAX_COMPONENT_BODIES_BYTES: usize = 16 * MAX_BODY_BYTES;
pub(crate) const MAX_LINE_BYTES: usize = 262_144;
pub(crate) const MAX_LINES: usize = 10_000;
pub(crate) const MAX_PROPS_PER_COMPONENT: usize = 512;
pub(crate) const MAX_PARAMS: usize = 32;
pub(crate) const MAX_PARAM_VALUE_BYTES: usize = 1_024;
pub(crate) const MAX_NAME_BYTES: usize = 128;
pub(crate) const MAX_DEPTH: usize = 3;
pub(crate) const MAX_VEVENTS: usize = MAX_BLOB_EXDATES + 1;
pub(crate) const MAX_COMPONENTS: usize = 50;
pub(crate) const MAX_VTIMEZONES: usize = 2 * MAX_VEVENTS;
pub(crate) const MAX_OBSERVANCES: usize = 128;
pub(crate) const MAX_VALARMS: usize = 16;
pub(crate) const MAX_TZ_TRANSITIONS: usize = 1_000;
pub(crate) const MAX_UID_BYTES: usize = 255;
pub(crate) const MAX_TEXT_FIELD_UNITS: usize = 65_536;
pub(crate) const MAX_TITLE_UNITS: usize = MAX_TEXT_FIELD_UNITS;
pub(crate) const MAX_DESCRIPTION_UNITS: usize = MAX_TEXT_FIELD_UNITS;
pub(crate) const MAX_LOCATION_UNITS: usize = MAX_TEXT_FIELD_UNITS;
pub(crate) const MAX_DISPLAY_NAME_UNITS: usize = 128;
pub(crate) const MAX_EMAIL_UNITS: usize = 254;
pub(crate) const MAX_ATTENDEES: usize = 200;
pub(crate) const MAX_TAGS: usize = 12;
pub(crate) const MAX_TAG_UNITS: usize = 32;
pub(crate) const MAX_CONFERENCE_URL_UNITS: usize = 2_048;
pub(crate) const MAX_REMINDER_MINUTES: i64 = 40_320;
pub(crate) const MAX_BLOB_EXDATES: usize = 730;
pub(crate) const MAX_EXTRA_DATES: usize = 500;
pub(crate) const MAX_EXTRA_ENTRIES: usize = 256;
pub(crate) const MAX_EXTRA_JSON_BYTES: usize = 16_384;
pub(crate) const MAX_ATTENDEE_PARAMS_JSON_BYTES: usize = 32_768;
pub(crate) const MAX_EXTRA_LINE_BYTES: usize = 8_192;
pub(crate) const MAX_ASTER_FIELDS_BYTES: usize = 8_192;
pub(crate) const MIN_YEAR: i32 = 1_900;
pub(crate) const MAX_YEAR: i32 = 2_200;
pub(crate) const MAX_INTERVAL: i64 = 365;
pub(crate) const MAX_COUNT: i64 = 10_000;
pub(crate) const MAX_PERIODS: usize = 20_000;
pub(crate) const MAX_WINDOW_RESULTS: usize = 10_000;
pub(crate) const MAX_CANDIDATES: usize = 200_000;
pub(crate) const MAX_SET_POS: i64 = 366;
pub(crate) const DAY_MS: i64 = 86_400_000;
pub(crate) const MAX_OCCURRENCE_SPAN_MS: i64 = 366 * DAY_MS;
pub(crate) const CPU_BUDGET_MS: u64 = 250;
pub(crate) const FOLD_OCTETS: usize = 75;
pub(crate) const PRODID: &str = "-//Aster//Aster Bridge//EN";
