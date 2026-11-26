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
use axum::http::{header, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use uuid::Uuid;

use super::paths::object_href;
use crate::calendar::store::StoreError;
use crate::dav::http_util::{dav_error, empty_status};
use crate::dav::xml::escape_xml;

pub const CALDAV_DECL: &str = "xmlns:C=\"urn:ietf:params:xml:ns:caldav\"";
pub const DEFAULT_RETRY_AFTER: u64 = 60;

pub fn caldav_error(status: StatusCode, local: &str) -> Response {
    dav_error(status, CALDAV_DECL, &format!("C:{}", local))
}

pub fn dav_precondition(status: StatusCode, local: &str) -> Response {
    dav_error(status, "", &format!("D:{}", local))
}

pub fn no_uid_conflict(calendar_id: Uuid, name: Option<&str>) -> Response {
    let inner = match name {
        Some(name) => format!(
            "<C:no-uid-conflict><D:href>{}</D:href></C:no-uid-conflict>",
            escape_xml(&object_href(calendar_id, name))
        ),
        None => "<C:no-uid-conflict/>".to_string(),
    };
    let body = format!(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?><D:error xmlns:D=\"DAV:\" {}>{}</D:error>",
        CALDAV_DECL, inner
    );
    (
        StatusCode::FORBIDDEN,
        [(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/xml; charset=utf-8"),
        )],
        body,
    )
        .into_response()
}

pub fn store_kind(error: &StoreError) -> &'static str {
    match error {
        StoreError::Unavailable => "unavailable",
        StoreError::Revoked => "revoked",
        StoreError::NoWriteKey => "no_write_key",
        StoreError::Retry { .. } => "retry",
        StoreError::Quota => "quota",
        StoreError::Backend => "backend",
        StoreError::Conflict => "conflict",
        StoreError::Precondition => "precondition",
        StoreError::Codec(_) => "codec",
        StoreError::UidConflict(_) => "uid_conflict",
        StoreError::Location => "location",
        StoreError::NotFound => "not_found",
        StoreError::TooLarge => "too_large",
        StoreError::InvalidToken => "invalid_token",
        StoreError::TooMany => "too_many",
    }
}

fn retry_response(retry_after: Option<u64>) -> Response {
    let seconds = retry_after.unwrap_or(DEFAULT_RETRY_AFTER).clamp(1, 3600);
    let mut resp = empty_status(StatusCode::SERVICE_UNAVAILABLE);
    if let Ok(value) = HeaderValue::from_str(&seconds.to_string()) {
        resp.headers_mut().insert(header::RETRY_AFTER, value);
    }
    resp
}

pub fn store_error_response(error: StoreError, calendar_id: Option<Uuid>) -> Response {
    let kind = store_kind(&error);
    let resp = match error {
        StoreError::Retry { retry_after } => retry_response(retry_after),
        StoreError::Quota => empty_status(StatusCode::INSUFFICIENT_STORAGE),
        StoreError::Backend => empty_status(StatusCode::BAD_GATEWAY),
        StoreError::Conflict => empty_status(StatusCode::CONFLICT),
        StoreError::Precondition => empty_status(StatusCode::PRECONDITION_FAILED),
        StoreError::NoWriteKey => dav_precondition(StatusCode::FORBIDDEN, "need-privileges"),
        StoreError::Revoked | StoreError::Unavailable => empty_status(StatusCode::FORBIDDEN),
        StoreError::Location => caldav_error(StatusCode::FORBIDDEN, "calendar-collection-location-ok"),
        StoreError::NotFound => empty_status(StatusCode::NOT_FOUND),
        StoreError::TooLarge => caldav_error(StatusCode::FORBIDDEN, "max-resource-size"),
        StoreError::InvalidToken => dav_precondition(StatusCode::FORBIDDEN, "valid-sync-token"),
        StoreError::TooMany => dav_precondition(StatusCode::INSUFFICIENT_STORAGE, "number-of-matches-within-limits"),
        StoreError::Codec(codec) => caldav_error(StatusCode::FORBIDDEN, codec.precondition()),
        StoreError::UidConflict(name) => match calendar_id {
            Some(id) => no_uid_conflict(id, name.as_deref()),
            None => no_uid_conflict(Uuid::nil(), None),
        },
    };
    tracing::info!(kind, status = resp.status().as_u16(), "caldav store request refused");
    resp
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::calendar::codec::CodecError;

    async fn body_of(resp: Response) -> String {
        let bytes = axum::body::to_bytes(resp.into_body(), 1 << 16).await.unwrap();
        String::from_utf8(bytes.to_vec()).unwrap()
    }

    #[tokio::test]
    async fn maps_every_store_error_to_its_status() {
        let cases: Vec<(StoreError, u16)> = vec![
            (StoreError::Retry { retry_after: None }, 503),
            (StoreError::Quota, 507),
            (StoreError::Backend, 502),
            (StoreError::Conflict, 409),
            (StoreError::Precondition, 412),
            (StoreError::NoWriteKey, 403),
            (StoreError::Revoked, 403),
            (StoreError::Unavailable, 403),
            (StoreError::Location, 403),
            (StoreError::NotFound, 404),
            (StoreError::TooLarge, 403),
            (StoreError::InvalidToken, 403),
            (StoreError::TooMany, 507),
            (StoreError::Codec(CodecError::ValidCalendarData), 403),
            (StoreError::UidConflict(Some("a.ics".into())), 403),
        ];
        for (error, status) in cases {
            let kind = store_kind(&error);
            assert_eq!(store_error_response(error, None).status().as_u16(), status, "{}", kind);
        }
    }

    #[tokio::test]
    async fn retry_carries_retry_after() {
        let resp = store_error_response(StoreError::Retry { retry_after: None }, None);
        assert_eq!(resp.headers()[header::RETRY_AFTER], "60");
        let resp = store_error_response(StoreError::Retry { retry_after: Some(7) }, None);
        assert_eq!(resp.headers()[header::RETRY_AFTER], "7");
    }

    #[tokio::test]
    async fn uid_conflict_names_the_existing_resource() {
        let id = Uuid::parse_str("0b6f2a8e-5d2c-4f0e-9a51-3c1d2e4f5a6b").unwrap();
        let body = body_of(store_error_response(StoreError::UidConflict(Some("a&b.ics".into())), Some(id))).await;
        assert!(body.contains("<C:no-uid-conflict><D:href>/calendars/user/0b6f2a8e-5d2c-4f0e-9a51-3c1d2e4f5a6b/a&amp;b.ics</D:href>"));
        assert!(body.contains(CALDAV_DECL));
    }

    #[tokio::test]
    async fn codec_errors_name_the_precondition() {
        let body = body_of(store_error_response(StoreError::Codec(CodecError::MaxInstances), None)).await;
        assert!(body.contains("<C:max-instances/>"));
        let body = body_of(store_error_response(StoreError::InvalidToken, None)).await;
        assert!(body.contains("<D:valid-sync-token/>"));
    }
}
