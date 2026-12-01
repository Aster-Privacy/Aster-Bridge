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
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use axum::body::Body;
use axum::extract::{Request, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use uuid::Uuid;
use zeroize::Zeroizing;

use super::errors::{caldav_error, dav_precondition, store_error_response};
use super::paths::{
    calendar_href, object_href, parse_calendar_path, parse_href_in_collection, unusable_object_name, CalPath, CALENDAR_HOME,
    CALENDARS_TOP,
};
use super::props::{
    calendar_data_xml, calendar_props, empty_element, home_props, multistatus, multistatus_with_token, normalize_color,
    object_props, propstat, render_propstats, response_block, status_response, unavailable_propstats, wants_calendar_data,
    wants_length,
    STATUS_FAILED_DEPENDENCY, STATUS_FORBIDDEN, STATUS_INSUFFICIENT_STORAGE, STATUS_NOT_FOUND, STATUS_OK,
};
use super::report::{parse_report, QueryFilter, QueryKind, Report, ReportError};
use super::xml::{parse_document, APPLE_ICAL_NS, CALDAV_NS};
use super::{ALLOW_HEADER, DAV_HEADER};
use crate::calendar::cache::GroupEntry;
use crate::calendar::codec::{BlobMap, DataSelection, TimeRange};
use crate::calendar::keys::CalendarKeyring;
use crate::calendar::store::{CalendarPatch, CalendarStore, CalendarView, StoreError, MAX_OBJECT_BYTES, UNREADABLE_RETRY_SECS};
use crate::dav::http_util::{empty_status, MAX_PROPS, MAX_XML_TEXT};
use crate::dav::server::{preconditions, DavState, MAX_BODY_BYTES};
use crate::dav::xml::{parse_propfind, PropRequest, QName, DAV_NS};
use crate::jmap::auth::AuthedAccount;

pub const MAX_DISPLAY_NAME_CHARS: usize = 128;
pub const MAX_DESCRIPTION_CHARS: usize = 1024;
pub const MAX_TIMEZONE_BYTES: usize = MAX_XML_TEXT;
const MAX_ORDER_CHARS: usize = 12;
const PREFILTER_MARGIN_MS: i64 = 86_400_000;
const ICS_CONTENT_TYPE: &str = "text/calendar; charset=utf-8";

fn route_kind(path: Option<&CalPath>) -> &'static str {
    match path {
        Some(CalPath::Top) => "top",
        Some(CalPath::Home) => "home",
        Some(CalPath::Calendar(_)) => "calendar",
        Some(CalPath::Object(..)) => "object",
        None => "unknown",
    }
}

pub fn dav_headers() -> [(header::HeaderName, HeaderValue); 2] {
    [
        (header::HeaderName::from_static("dav"), HeaderValue::from_static(DAV_HEADER)),
        (header::ALLOW, HeaderValue::from_static(ALLOW_HEADER)),
    ]
}

fn not_allowed() -> Response {
    (StatusCode::METHOD_NOT_ALLOWED, dav_headers(), "").into_response()
}

fn bad_request() -> Response {
    empty_status(StatusCode::BAD_REQUEST)
}

fn depth_header(headers: &HeaderMap) -> Option<String> {
    headers
        .get("depth")
        .map(|value| value.to_str().unwrap_or("invalid").trim().to_ascii_lowercase())
}

#[allow(clippy::result_large_err)]
async fn read_xml(req: Request) -> Result<String, Response> {
    let bytes = axum::body::to_bytes(req.into_body(), MAX_BODY_BYTES)
        .await
        .map_err(|_| empty_status(StatusCode::PAYLOAD_TOO_LARGE))?;
    String::from_utf8(bytes.to_vec()).map_err(|_| bad_request())
}

fn charset_ok(headers: &HeaderMap) -> bool {
    let Some(value) = headers.get(header::CONTENT_TYPE) else {
        return true;
    };
    let Ok(value) = value.to_str() else {
        return false;
    };
    value.split(';').skip(1).all(|param| {
        let mut parts = param.splitn(2, '=');
        let key = parts.next().unwrap_or("").trim();
        if !key.eq_ignore_ascii_case("charset") {
            return true;
        }
        let charset = parts.next().unwrap_or("").trim().trim_matches('"');
        charset.eq_ignore_ascii_case("utf-8") || charset.eq_ignore_ascii_case("utf8")
    })
}

fn declared_length(headers: &HeaderMap) -> Option<u64> {
    headers
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.trim().parse().ok())
}

#[allow(clippy::result_large_err)]
fn read_refused(error: StoreError, path: &CalPath) -> Result<Option<Arc<CalendarKeyring>>, Response> {
    match error {
        StoreError::Unavailable | StoreError::Revoked => match path {
            CalPath::Top | CalPath::Home => Ok(None),
            _ => Err(empty_status(StatusCode::NOT_FOUND)),
        },
        other => Err(store_error_response(other, None)),
    }
}

#[allow(clippy::result_large_err)]
async fn ready_for_read(store: &CalendarStore, path: &CalPath) -> Result<Option<Arc<CalendarKeyring>>, Response> {
    match store.ready().await {
        Ok(ring) => Ok(Some(ring)),
        Err(error) => read_refused(error, path),
    }
}

async fn readable_calendars(store: &CalendarStore, ring: &CalendarKeyring) -> Vec<CalendarView> {
    store
        .calendars(ring)
        .await
        .into_iter()
        .filter(|view| view.readable)
        .collect()
}

async fn view_for(store: &CalendarStore, ring: &CalendarKeyring, id: Uuid) -> Option<CalendarView> {
    store.calendar(ring, id).await.filter(|view| view.readable)
}

pub async fn calendar_handler(_account: AuthedAccount, State(state): State<DavState>, req: Request) -> Response {
    let method = req.method().clone();
    let path = parse_calendar_path(req.uri().path());
    let kind = route_kind(path.as_ref());
    let resp = match (path, state.calendar.clone()) {
        (Some(path), Some(store)) => dispatch(&state, &store, path, req).await,
        (None, Some(store)) if method == axum::http::Method::PUT => refuse_unusable_name(&store, req.uri().path()).await,
        _ => empty_status(StatusCode::NOT_FOUND),
    };
    tracing::debug!(route = kind, method = method.as_str(), status = resp.status().as_u16(), "caldav request");
    resp
}

async fn refuse_unusable_name(store: &CalendarStore, raw: &str) -> Response {
    let Some(id) = unusable_object_name(raw) else {
        return empty_status(StatusCode::NOT_FOUND);
    };
    let Ok(ring) = store.ready().await else {
        return empty_status(StatusCode::NOT_FOUND);
    };
    if store.calendar(&ring, id).await.is_none() {
        return empty_status(StatusCode::NOT_FOUND);
    }
    caldav_error(StatusCode::FORBIDDEN, "valid-calendar-object-resource")
}

async fn dispatch(state: &DavState, store: &CalendarStore, path: CalPath, req: Request) -> Response {
    let method = req.method().as_str().to_ascii_uppercase();
    match method.as_str() {
        "OPTIONS" => (StatusCode::OK, dav_headers(), "").into_response(),
        "PROPFIND" => propfind(store, path, req).await,
        "REPORT" => match path {
            CalPath::Calendar(id) => report(state, store, id, req).await,
            _ => dav_precondition(StatusCode::FORBIDDEN, "supported-report"),
        },
        "GET" | "HEAD" => match path {
            CalPath::Object(id, name) => get_object(store, id, &name, method == "HEAD").await,
            _ => not_allowed(),
        },
        "PUT" => match path {
            CalPath::Object(id, name) => put_object(store, id, &name, req).await,
            _ => not_allowed(),
        },
        "DELETE" => match path {
            CalPath::Object(id, name) => {
                let pre = preconditions(req.headers());
                match store.delete(id, &name, &pre).await {
                    Ok(()) => empty_status(StatusCode::NO_CONTENT),
                    Err(error) => store_error_response(error, Some(id)),
                }
            }
            _ => not_allowed(),
        },
        "PROPPATCH" => match path {
            CalPath::Calendar(id) => proppatch(store, id, req).await,
            _ => empty_status(StatusCode::FORBIDDEN),
        },
        _ => not_allowed(),
    }
}

async fn propfind(store: &CalendarStore, path: CalPath, req: Request) -> Response {
    let depth = match (depth_header(req.headers()).as_deref(), path.is_collection()) {
        (Some("0"), _) | (None, false) => 0,
        (Some("1"), true) => 1,
        (Some("1"), false) => 0,
        (Some("infinity"), _) | (None, true) => {
            return dav_precondition(StatusCode::FORBIDDEN, "propfind-finite-depth");
        }
        _ => return bad_request(),
    };
    let body = match read_xml(req).await {
        Ok(body) => body,
        Err(resp) => return resp,
    };
    let Ok(props) = parse_propfind(&body) else {
        return bad_request();
    };
    let ring = match ready_for_read(store, &path).await {
        Ok(ring) => ring,
        Err(resp) => return resp,
    };
    let mut out = String::new();
    match &path {
        CalPath::Top => {
            out.push_str(&response_block(CALENDARS_TOP, &render_propstats(&props, &home_props())));
            if depth == 1 {
                out.push_str(&response_block(CALENDAR_HOME, &render_propstats(&props, &home_props())));
            }
        }
        CalPath::Home => {
            out.push_str(&response_block(CALENDAR_HOME, &render_propstats(&props, &home_props())));
            if let (1, Some(ring)) = (depth, ring.as_ref()) {
                for view in readable_calendars(store, ring).await {
                    out.push_str(&response_block(
                        &calendar_href(view.id),
                        &render_propstats(&props, &calendar_props(&view)),
                    ));
                }
            }
        }
        CalPath::Calendar(id) => {
            let Some(ring) = ring else {
                return empty_status(StatusCode::NOT_FOUND);
            };
            let Some(view) = view_for(store, &ring, *id).await else {
                return empty_status(StatusCode::NOT_FOUND);
            };
            out.push_str(&response_block(&calendar_href(*id), &render_propstats(&props, &calendar_props(&view))));
            if depth == 1 {
                let mut members = store.members(*id).await;
                members.sort();
                let length = wants_length(&props);
                for (name, etag) in members {
                    let size = if length {
                        store.get(&ring, *id, &name).await.map(|r| r.ics.len())
                    } else {
                        None
                    };
                    out.push_str(&response_block(
                        &object_href(*id, &name),
                        &render_propstats(&props, &object_props(&etag, size, view.writable, None)),
                    ));
                }
            }
        }
        CalPath::Object(id, name) => {
            let Some(ring) = ring else {
                return empty_status(StatusCode::NOT_FOUND);
            };
            let Some(view) = view_for(store, &ring, *id).await else {
                return empty_status(StatusCode::NOT_FOUND);
            };
            let Some(rendered) = store.get(&ring, *id, name).await else {
                if !store.contains(*id, name).await {
                    return empty_status(StatusCode::NOT_FOUND);
                }
                tracing::warn!("caldav member could not be rendered");
                out.push_str(&response_block(&object_href(*id, name), &unavailable_propstats(&props)));
                return multistatus(&out);
            };
            out.push_str(&response_block(
                &object_href(*id, name),
                &render_propstats(
                    &props,
                    &object_props(&rendered.etag, Some(rendered.ics.len()), view.writable, None),
                ),
            ));
        }
    }
    multistatus(&out)
}

fn report_error(error: ReportError) -> Response {
    match error {
        ReportError::Bad => bad_request(),
        ReportError::Dav(local) => dav_precondition(StatusCode::FORBIDDEN, local),
        ReportError::Caldav(local) => caldav_error(StatusCode::FORBIDDEN, local),
    }
}

struct ReportContext<'a> {
    store: &'a CalendarStore,
    ring: &'a CalendarKeyring,
    id: Uuid,
    writable: bool,
    props: &'a PropRequest,
    data: &'a DataSelection,
}

fn has_alarm(ics: &str) -> bool {
    ics.lines().any(|line| line.trim_end_matches('\r').eq_ignore_ascii_case("BEGIN:VALARM"))
}

async fn object_response(ctx: &ReportContext<'_>, name: &str, etag: &str, no_alarm: bool) -> Option<String> {
    let href = object_href(ctx.id, name);
    let wants_data = wants_calendar_data(ctx.props);
    let length = wants_length(ctx.props);
    if !wants_data && !length && !no_alarm {
        return Some(response_block(
            &href,
            &render_propstats(ctx.props, &object_props(etag, None, ctx.writable, None)),
        ));
    }
    let Some(rendered) = ctx.store.get(ctx.ring, ctx.id, name).await else {
        if !ctx.store.contains(ctx.id, name).await {
            return None;
        }
        tracing::warn!("caldav member could not be rendered");
        return Some(response_block(&href, &unavailable_propstats(ctx.props)));
    };
    if no_alarm && has_alarm(&rendered.ics) {
        return None;
    }
    let data = if wants_data {
        ctx.store
            .codec()
            .select(&rendered.ics, ctx.data)
            .ok()
            .map(|selected| calendar_data_xml(&selected))
    } else {
        None
    };
    let size = length.then_some(rendered.ics.len());
    Some(response_block(
        &href,
        &render_propstats(ctx.props, &object_props(&rendered.etag, size, ctx.writable, data)),
    ))
}

fn prefilter(group: &GroupEntry, range: &TimeRange) -> bool {
    if group.recurring {
        return true;
    }
    if let Some(end) = range.end_ms {
        if end.saturating_add(PREFILTER_MARGIN_MS) <= group.first_start {
            return false;
        }
    }
    if let (Some(start), Some(last)) = (range.start_ms, group.last_end) {
        if start.saturating_sub(PREFILTER_MARGIN_MS) > last {
            return false;
        }
    }
    true
}

async fn report(state: &DavState, store: &CalendarStore, id: Uuid, req: Request) -> Response {
    let depth = depth_header(req.headers());
    let body = match read_xml(req).await {
        Ok(body) => body,
        Err(resp) => return resp,
    };
    let report = match parse_report(&body) {
        Ok(report) => report,
        Err(error) => return report_error(error),
    };
    let ring = match store.ready().await {
        Ok(ring) => ring,
        Err(StoreError::Unavailable | StoreError::Revoked) => return empty_status(StatusCode::NOT_FOUND),
        Err(error) => return store_error_response(error, Some(id)),
    };
    let Some(view) = view_for(store, &ring, id).await else {
        return empty_status(StatusCode::NOT_FOUND);
    };
    match report {
        Report::Multiget { props, data, hrefs } => {
            let ctx = ReportContext {
                store,
                ring: &ring,
                id,
                writable: view.writable,
                props: &props,
                data: &data,
            };
            let members: HashMap<String, String> = store.members(id).await.into_iter().collect();
            let bind_port = state.bind_port;
            let authority_ok = move |authority: &str| crate::network::current().host_allowed(authority, bind_port);
            let mut seen = HashSet::new();
            let mut out = String::new();
            for href in hrefs {
                if !seen.insert(href.clone()) {
                    continue;
                }
                let hit = parse_href_in_collection(&href, id, &authority_ok)
                    .and_then(|name| members.get(&name).map(|etag| (name, etag.clone())));
                let block = match hit {
                    Some((name, etag)) => object_response(&ctx, &name, &etag, false).await,
                    None => None,
                };
                out.push_str(&block.unwrap_or_else(|| status_response(&href, STATUS_NOT_FOUND)));
            }
            multistatus(&out)
        }
        Report::Query { props, data, filter } => {
            if depth.as_deref() == Some("0") || filter.kind == QueryKind::Nothing {
                return multistatus("");
            }
            let ctx = ReportContext {
                store,
                ring: &ring,
                id,
                writable: view.writable,
                props: &props,
                data: &data,
            };
            let hits = match query_hits(store, &ring, id, &filter).await {
                Ok(hits) => hits,
                Err(error) => return store_error_response(error, Some(id)),
            };
            let mut out = String::new();
            for (name, etag) in hits {
                if let Some(block) = object_response(&ctx, &name, &etag, filter.no_alarm).await {
                    out.push_str(&block);
                }
            }
            multistatus(&out)
        }
        Report::Sync { props, data, token, limit } => {
            if matches!(depth.as_deref(), Some(d) if d != "0" && d != "1") {
                return bad_request();
            }
            let token = Some(token.as_str()).filter(|t| !t.trim().is_empty());
            let changes = match store.changes(id, token, limit).await {
                Ok(changes) => changes,
                Err(error) => return store_error_response(error, Some(id)),
            };
            let ctx = ReportContext {
                store,
                ring: &ring,
                id,
                writable: view.writable,
                props: &props,
                data: &data,
            };
            let mut changed = changes.changed;
            changed.sort();
            let mut out = String::new();
            for (name, etag) in changed {
                let block = object_response(&ctx, &name, &etag, false).await;
                out.push_str(&block.unwrap_or_else(|| status_response(&object_href(id, &name), STATUS_NOT_FOUND)));
            }
            let mut removed = changes.removed;
            removed.sort();
            for name in removed {
                out.push_str(&status_response(&object_href(id, &name), STATUS_NOT_FOUND));
            }
            if changes.truncated {
                out.push_str(&status_response(&calendar_href(id), STATUS_INSUFFICIENT_STORAGE));
            }
            multistatus_with_token(&out, Some(&changes.token))
        }
    }
}

async fn query_hits(
    store: &CalendarStore,
    ring: &Arc<CalendarKeyring>,
    id: Uuid,
    filter: &QueryFilter,
) -> Result<Vec<(String, String)>, StoreError> {
    let codec = store.codec().clone();
    let range = filter.time_range;
    let props = filter.props.clone();
    let wanted = move |group: &GroupEntry| range.as_ref().is_none_or(|r| prefilter(group, r));
    let test = move |blobs: &[&BlobMap]| {
        range.as_ref().is_none_or(|r| codec.overlaps(blobs, r)) && props.iter().all(|p| codec.text_match(blobs, p))
    };
    let mut hits = store.matching(ring, id, wanted, test).await?;
    hits.sort();
    Ok(hits)
}

async fn get_object(store: &CalendarStore, id: Uuid, name: &str, head: bool) -> Response {
    let ring = match store.ready().await {
        Ok(ring) => ring,
        Err(StoreError::Unavailable | StoreError::Revoked) => return empty_status(StatusCode::NOT_FOUND),
        Err(error) => return store_error_response(error, Some(id)),
    };
    if view_for(store, &ring, id).await.is_none() {
        return empty_status(StatusCode::NOT_FOUND);
    }
    let Some(rendered) = store.get(&ring, id, name).await else {
        if !store.contains(id, name).await {
            return empty_status(StatusCode::NOT_FOUND);
        }
        tracing::warn!("caldav member could not be rendered");
        return store_error_response(
            StoreError::Retry {
                retry_after: Some(UNREADABLE_RETRY_SECS),
            },
            Some(id),
        );
    };
    let length = rendered.ics.len();
    let body = if head { Body::empty() } else { Body::from(rendered.ics.to_string()) };
    let mut resp = (StatusCode::OK, body).into_response();
    let headers = resp.headers_mut();
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(ICS_CONTENT_TYPE));
    if let Ok(etag) = HeaderValue::from_str(&rendered.etag) {
        headers.insert(header::ETAG, etag);
    }
    headers.insert(header::CONTENT_LENGTH, HeaderValue::from(length));
    resp
}

async fn put_object(store: &CalendarStore, id: Uuid, name: &str, req: Request) -> Response {
    if !charset_ok(req.headers()) {
        return empty_status(StatusCode::UNSUPPORTED_MEDIA_TYPE);
    }
    if declared_length(req.headers()).is_some_and(|len| len > MAX_OBJECT_BYTES as u64) {
        return caldav_error(StatusCode::FORBIDDEN, "max-resource-size");
    }
    let pre = preconditions(req.headers());
    let body = match axum::body::to_bytes(req.into_body(), MAX_OBJECT_BYTES).await {
        Ok(bytes) => Zeroizing::new(bytes.to_vec()),
        Err(_) => return caldav_error(StatusCode::FORBIDDEN, "max-resource-size"),
    };
    match store.put(id, name, &body, &pre).await {
        Ok(outcome) if outcome.created => empty_status(StatusCode::CREATED),
        Ok(_) => empty_status(StatusCode::NO_CONTENT),
        Err(error) => store_error_response(error, Some(id)),
    }
}

enum PatchValue {
    Name(String),
    Color(String),
    Ignored,
}

fn accepted_without_storage(name: &QName, value: &str) -> bool {
    if name.is(APPLE_ICAL_NS, "calendar-order") {
        let trimmed = value.trim();
        return !trimmed.is_empty() && trimmed.len() <= MAX_ORDER_CHARS && trimmed.parse::<i32>().is_ok();
    }
    if name.is(CALDAV_NS, "calendar-description") {
        return value.chars().count() <= MAX_DESCRIPTION_CHARS
            && !value.chars().any(|c| c.is_control() && !matches!(c, '\n' | '\r' | '\t'));
    }
    if name.is(CALDAV_NS, "calendar-timezone") {
        let trimmed = value.trim();
        return value.len() <= MAX_TIMEZONE_BYTES
            && !trimmed.contains('\0')
            && trimmed.starts_with("BEGIN:VCALENDAR")
            && trimmed.ends_with("END:VCALENDAR")
            && trimmed.contains("BEGIN:VTIMEZONE");
    }
    false
}

fn removable_without_storage(name: &QName) -> bool {
    name.is(DAV_NS, "displayname")
        || name.is(APPLE_ICAL_NS, "calendar-order")
        || name.is(CALDAV_NS, "calendar-description")
        || name.is(CALDAV_NS, "calendar-timezone")
}

fn patch_value(name: &QName, value: Option<&str>) -> Option<PatchValue> {
    let Some(value) = value else {
        return removable_without_storage(name).then_some(PatchValue::Ignored);
    };
    if accepted_without_storage(name, value) {
        return Some(PatchValue::Ignored);
    }
    if name.is(DAV_NS, "displayname") {
        let trimmed = value.trim();
        let count = trimmed.chars().count();
        if count == 0 || count > MAX_DISPLAY_NAME_CHARS || trimmed.chars().any(char::is_control) {
            return None;
        }
        return Some(PatchValue::Name(trimmed.to_string()));
    }
    if name.is(APPLE_ICAL_NS, "calendar-color") {
        let trimmed = value.trim();
        if trimmed.len() != 7 && trimmed.len() != 9 {
            return None;
        }
        return normalize_color(trimmed).map(PatchValue::Color);
    }
    None
}

fn element_list<'a>(names: impl Iterator<Item = &'a QName>) -> String {
    names.map(empty_element).collect()
}

async fn proppatch(store: &CalendarStore, id: Uuid, req: Request) -> Response {
    let body = match read_xml(req).await {
        Ok(body) => body,
        Err(resp) => return resp,
    };
    let Ok(Some(root)) = parse_document(&body) else {
        return bad_request();
    };
    if !root.is_dav("propertyupdate") {
        return bad_request();
    }
    let mut items: Vec<(QName, Option<String>)> = Vec::new();
    for action in &root.children {
        let set = if action.is_dav("set") {
            true
        } else if action.is_dav("remove") {
            false
        } else {
            return bad_request();
        };
        for prop in action.children_named(DAV_NS, "prop") {
            for child in &prop.children {
                if items.len() >= MAX_PROPS {
                    return bad_request();
                }
                let value = set.then(|| child.text.clone());
                items.push((child.name.clone(), value));
            }
        }
    }
    let mut patch = CalendarPatch { name: None, color: None };
    let mut failed = Vec::new();
    for (name, value) in &items {
        match patch_value(name, value.as_deref()) {
            Some(PatchValue::Name(n)) => patch.name = Some(n),
            Some(PatchValue::Color(c)) => patch.color = Some(c),
            Some(PatchValue::Ignored) => {}
            None => failed.push(name.clone()),
        }
    }
    let href = calendar_href(id);
    if !failed.is_empty() {
        let bad = element_list(failed.iter());
        let rest = element_list(items.iter().map(|(n, _)| n).filter(|n| !failed.contains(n)));
        let mut stats = propstat(&bad, STATUS_FORBIDDEN);
        if !rest.is_empty() {
            stats.push_str(&propstat(&rest, STATUS_FAILED_DEPENDENCY));
        }
        return multistatus(&response_block(&href, &stats));
    }
    if items.is_empty() {
        return multistatus(&response_block(&href, &propstat("", STATUS_OK)));
    }
    if patch.name.is_none() && patch.color.is_none() {
        let ok = element_list(items.iter().map(|(n, _)| n));
        return multistatus(&response_block(&href, &propstat(&ok, STATUS_OK)));
    }
    match store.patch_calendar(id, &patch).await {
        Ok(()) => {
            let ok = element_list(items.iter().map(|(n, _)| n));
            multistatus(&response_block(&href, &propstat(&ok, STATUS_OK)))
        }
        Err(error) => store_error_response(error, Some(id)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn headers(pairs: &[(&'static str, &str)]) -> HeaderMap {
        let mut map = HeaderMap::new();
        for (name, value) in pairs {
            map.insert(*name, HeaderValue::from_str(value).unwrap());
        }
        map
    }

    #[test]
    fn charset_must_be_utf8() {
        assert!(charset_ok(&headers(&[])));
        assert!(charset_ok(&headers(&[("content-type", "text/calendar")])));
        assert!(charset_ok(&headers(&[("content-type", "text/calendar; charset=UTF-8")])));
        assert!(charset_ok(&headers(&[("content-type", "text/calendar; charset=\"utf-8\"; component=vevent")])));
        assert!(!charset_ok(&headers(&[("content-type", "text/calendar; charset=iso-8859-1")])));
    }

    #[test]
    fn alarms_are_found_in_rendered_text() {
        assert!(has_alarm("BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nBEGIN:VALARM\r\nEND:VALARM\r\n"));
        assert!(!has_alarm("BEGIN:VCALENDAR\r\nDESCRIPTION:BEGIN:VALARM\r\n"));
    }

    #[test]
    fn prefilter_keeps_recurring_and_nearby_events() {
        let mut group = GroupEntry {
            href: "a.ics".into(),
            uid: "a".into(),
            uid_override: None,
            master: None,
            members: Vec::new(),
            fingerprint: Vec::new(),
            etag: "\"x\"".into(),
            first_start: 10 * PREFILTER_MARGIN_MS,
            last_end: Some(11 * PREFILTER_MARGIN_MS),
            recurring: false,
        };
        let before = TimeRange { start_ms: Some(0), end_ms: Some(PREFILTER_MARGIN_MS) };
        let after = TimeRange { start_ms: Some(20 * PREFILTER_MARGIN_MS), end_ms: None };
        let around = TimeRange { start_ms: Some(10 * PREFILTER_MARGIN_MS), end_ms: Some(12 * PREFILTER_MARGIN_MS) };
        assert!(!prefilter(&group, &before));
        assert!(!prefilter(&group, &after));
        assert!(prefilter(&group, &around));
        group.recurring = true;
        group.last_end = None;
        assert!(prefilter(&group, &before));
    }

    #[test]
    fn proppatch_values_are_checked() {
        let name = QName::new(DAV_NS, "displayname");
        let color = QName::new(APPLE_ICAL_NS, "calendar-color");
        assert!(matches!(patch_value(&name, Some("  Work  ")), Some(PatchValue::Name(n)) if n == "Work"));
        assert!(patch_value(&name, Some("   ")).is_none());
        assert!(patch_value(&name, Some("a\u{0007}b")).is_none());
        assert!(patch_value(&name, Some(&"x".repeat(MAX_DISPLAY_NAME_CHARS + 1))).is_none());
        assert!(matches!(patch_value(&name, None), Some(PatchValue::Ignored)));
        assert!(matches!(patch_value(&color, Some("#ff8800cc")), Some(PatchValue::Color(c)) if c == "#FF8800"));
        assert!(patch_value(&color, Some("#f80")).is_none());
        assert!(patch_value(&color, Some("red")).is_none());
        assert!(patch_value(&QName::new(DAV_NS, "getetag"), Some("x")).is_none());
        assert!(patch_value(&QName::new(DAV_NS, "getetag"), None).is_none());
        assert!(patch_value(&color, None).is_none());
        assert!(patch_value(&QName::new(DAV_NS, "resourcetype"), None).is_none());
        assert!(patch_value(&QName::new(CALDAV_NS, "supported-calendar-component-set"), Some("VTODO")).is_none());
    }

    #[test]
    fn client_only_calendar_properties_are_accepted_within_bounds() {
        let order = QName::new(APPLE_ICAL_NS, "calendar-order");
        let description = QName::new(CALDAV_NS, "calendar-description");
        let zone = QName::new(CALDAV_NS, "calendar-timezone");
        let ignored = |name: &QName, value: Option<&str>| matches!(patch_value(name, value), Some(PatchValue::Ignored));

        assert!(ignored(&order, Some("3")));
        assert!(ignored(&order, Some(" -42 ")));
        assert!(ignored(&order, None));
        assert!(!ignored(&order, Some("")));
        assert!(!ignored(&order, Some("first")));
        assert!(!ignored(&order, Some("1.5")));
        assert!(!ignored(&order, Some(&"9".repeat(MAX_ORDER_CHARS + 1))));
        assert!(!ignored(&order, Some("99999999999")));

        assert!(ignored(&description, Some("")));
        assert!(ignored(&description, Some("Team rota\nSecond line\twith tab")));
        assert!(ignored(&description, Some(&"d".repeat(MAX_DESCRIPTION_CHARS))));
        assert!(ignored(&description, None));
        assert!(!ignored(&description, Some(&"d".repeat(MAX_DESCRIPTION_CHARS + 1))));
        assert!(!ignored(&description, Some("bell\u{0007}")));
        assert!(!ignored(&description, Some("nul\u{0000}")));

        let vtimezone = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VTIMEZONE\r\nTZID:Europe/Berlin\r\nEND:VTIMEZONE\r\nEND:VCALENDAR\r\n";
        assert!(ignored(&zone, Some(vtimezone)));
        assert!(ignored(&zone, None));
        assert!(!ignored(&zone, Some("Europe/Berlin")));
        assert!(!ignored(&zone, Some("BEGIN:VCALENDAR\r\nEND:VCALENDAR")));
        assert!(!ignored(&zone, Some(&vtimezone.replace("TZID", "TZ\0ID"))));
        let padded = format!("{}{}", vtimezone, " ".repeat(MAX_TIMEZONE_BYTES));
        assert!(!ignored(&zone, Some(&padded)));

        let display = QName::new(DAV_NS, "displayname");
        assert!(ignored(&display, None));
        assert!(!ignored(&display, Some("Work")));
    }
}
