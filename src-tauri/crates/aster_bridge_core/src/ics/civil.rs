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
use super::limits::DAY_MS;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Wall {
    pub year: i64,
    pub month: i64,
    pub day: i64,
    pub hour: i64,
    pub minute: i64,
    pub second: i64,
    pub millisecond: i64,
}

pub(crate) fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = if month > 2 { month - 3 } else { month + 9 };
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

pub(crate) fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (if m <= 2 { y + 1 } else { y }, m, d)
}

pub(crate) fn is_leap(year: i64) -> bool {
    (year % 4 == 0 && year % 100 != 0) || year % 400 == 0
}

pub(crate) fn days_in_month(year: i64, month: i64) -> i64 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap(year) => 29,
        2 => 28,
        _ => 0,
    }
}

pub(crate) fn weekday_of_day(day: i64) -> i64 {
    (day + 4).rem_euclid(7)
}

pub(crate) fn wall_to_ms(wall: &Wall) -> i64 {
    let month_index = wall.year * 12 + (wall.month - 1);
    let year = month_index.div_euclid(12);
    let month = month_index.rem_euclid(12) + 1;
    let days = days_from_civil(year, month, 1) + (wall.day - 1);
    days.saturating_mul(DAY_MS)
        .saturating_add(wall.hour.saturating_mul(3_600_000))
        .saturating_add(wall.minute.saturating_mul(60_000))
        .saturating_add(wall.second.saturating_mul(1_000))
        .saturating_add(wall.millisecond)
}

pub(crate) fn wall_from_ms(ms: i64) -> Wall {
    let days = ms.div_euclid(DAY_MS);
    let rest = ms.rem_euclid(DAY_MS);
    let (year, month, day) = civil_from_days(days);
    Wall {
        year,
        month,
        day,
        hour: rest / 3_600_000,
        minute: (rest / 60_000) % 60,
        second: (rest / 1_000) % 60,
        millisecond: rest % 1_000,
    }
}

pub(crate) fn date_wall(year: i64, month: i64, day: i64) -> Wall {
    Wall {
        year,
        month,
        day,
        hour: 0,
        minute: 0,
        second: 0,
        millisecond: 0,
    }
}

pub(crate) fn day_number(year: i64, month: i64, day: i64) -> i64 {
    wall_to_ms(&date_wall(year, month, day)).div_euclid(DAY_MS)
}

pub(crate) fn format_iso(ms: i64) -> String {
    let w = wall_from_ms(ms);
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:03}Z",
        w.year, w.month, w.day, w.hour, w.minute, w.second, w.millisecond
    )
}

pub(crate) fn format_basic_utc(ms: i64) -> String {
    let w = wall_from_ms(ms);
    format!(
        "{:04}{:02}{:02}T{:02}{:02}{:02}Z",
        w.year, w.month, w.day, w.hour, w.minute, w.second
    )
}

pub(crate) fn format_basic_wall(w: &Wall) -> String {
    format!(
        "{:04}{:02}{:02}T{:02}{:02}{:02}",
        w.year, w.month, w.day, w.hour, w.minute, w.second
    )
}

pub(crate) fn format_basic_date(w: &Wall) -> String {
    format!("{:04}{:02}{:02}", w.year, w.month, w.day)
}

pub(crate) fn format_date_key(w: &Wall) -> String {
    format!("{:04}-{:02}-{:02}", w.year, w.month, w.day)
}

pub(crate) fn digits(bytes: &[u8]) -> Option<i64> {
    if bytes.is_empty() || bytes.len() > 9 || !bytes.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let mut value: i64 = 0;
    for b in bytes {
        value = value * 10 + i64::from(b - b'0');
    }
    Some(value)
}

pub(crate) fn valid_wall(w: &Wall) -> bool {
    (1..=12).contains(&w.month)
        && w.day >= 1
        && w.day <= days_in_month(w.year, w.month)
        && (0..24).contains(&w.hour)
        && (0..60).contains(&w.minute)
        && (0..60).contains(&w.second)
        && (0..1000).contains(&w.millisecond)
}

pub(crate) enum IsoTime {
    Utc(i64),
    Floating(Wall),
}

pub(crate) fn parse_iso(value: &str) -> Option<IsoTime> {
    let b = value.trim().as_bytes();
    if b.len() < 10 || b[4] != b'-' || b[7] != b'-' {
        return None;
    }
    let mut w = date_wall(digits(&b[0..4])?, digits(&b[5..7])?, digits(&b[8..10])?);
    if b.len() == 10 {
        return if valid_wall(&w) {
            Some(IsoTime::Utc(wall_to_ms(&w)))
        } else {
            None
        };
    }
    if b[10] != b'T' || b.len() < 16 || b[13] != b':' {
        return None;
    }
    w.hour = digits(&b[11..13])?;
    w.minute = digits(&b[14..16])?;
    let mut i = 16;
    if b.len() > i && b[i] == b':' {
        if b.len() < i + 3 {
            return None;
        }
        w.second = digits(&b[i + 1..i + 3])?;
        i += 3;
        if b.len() > i && b[i] == b'.' {
            let start = i + 1;
            let mut end = start;
            while end < b.len() && b[end].is_ascii_digit() {
                end += 1;
            }
            if end == start || end - start > 9 {
                return None;
            }
            let mut ms = 0;
            for k in 0..3 {
                let digit = b.get(start + k).filter(|_| start + k < end);
                ms = ms * 10 + digit.map(|d| i64::from(d - b'0')).unwrap_or(0);
            }
            w.millisecond = ms;
            i = end;
        }
    }
    if !valid_wall(&w) {
        return None;
    }
    let rest = &b[i..];
    if rest.is_empty() {
        return Some(IsoTime::Floating(w));
    }
    if rest == b"Z" || rest == b"z" {
        return Some(IsoTime::Utc(wall_to_ms(&w)));
    }
    if rest.len() == 6 && (rest[0] == b'+' || rest[0] == b'-') && rest[3] == b':' {
        let hours = digits(&rest[1..3])?;
        let minutes = digits(&rest[4..6])?;
        if hours > 23 || minutes > 59 {
            return None;
        }
        let offset = (hours * 60 + minutes) * 60_000;
        let base = wall_to_ms(&w);
        return Some(IsoTime::Utc(if rest[0] == b'+' {
            base - offset
        } else {
            base + offset
        }));
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn civil_round_trip_over_range() {
        let mut day = days_from_civil(1899, 1, 1);
        let end = days_from_civil(2201, 12, 31);
        while day <= end {
            let (y, m, d) = civil_from_days(day);
            assert_eq!(days_from_civil(y, m, d), day);
            assert!(d >= 1 && d <= days_in_month(y, m));
            day += 1;
        }
        assert_eq!(days_from_civil(1970, 1, 1), 0);
        assert_eq!(weekday_of_day(0), 4);
        assert_eq!(day_number(2024, 2, 29) + 1, day_number(2024, 3, 1));
        assert_eq!(wall_to_ms(&date_wall(2026, 13, 1)), wall_to_ms(&date_wall(2027, 1, 1)));
    }

    #[test]
    fn iso_parse_and_format() {
        let ms = match parse_iso("2026-03-08T10:30:00.250Z") {
            Some(IsoTime::Utc(v)) => v,
            _ => panic!("parse"),
        };
        assert_eq!(format_iso(ms), "2026-03-08T10:30:00.250Z");
        assert_eq!(format_basic_utc(ms), "20260308T103000Z");
        assert!(parse_iso("2026-02-30T00:00:00Z").is_none());
        assert!(parse_iso("2026-01-01T00:00:60Z").is_none());
        assert!(matches!(parse_iso("2026-01-01T05:00"), Some(IsoTime::Floating(_))));
        match parse_iso("2026-01-01T05:00:00+02:00") {
            Some(IsoTime::Utc(v)) => assert_eq!(format_iso(v), "2026-01-01T03:00:00.000Z"),
            _ => panic!("offset"),
        }
        match parse_iso("2026-01-01T05:00:00.5Z") {
            Some(IsoTime::Utc(v)) => assert_eq!(format_iso(v), "2026-01-01T05:00:00.500Z"),
            _ => panic!("fraction"),
        }
    }
}
