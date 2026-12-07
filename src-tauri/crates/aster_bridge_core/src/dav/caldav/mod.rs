//
// Aster Communications Inc.
//
// Copyright (c) 2026 Aster Communications Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later
//
pub mod errors;
pub mod handlers;
pub mod paths;
pub mod props;
pub mod report;
pub mod xml;

use axum::routing::any;
use axum::Router;

use crate::dav::server::DavState;

pub const DAV_HEADER: &str = "1, 3, access-control, addressbook, calendar-access";
pub const ALLOW_HEADER: &str = "OPTIONS, GET, HEAD, PUT, DELETE, PROPFIND, PROPPATCH, REPORT";
pub const WELL_KNOWN_CALDAV_PATH: &str = "/.well-known/caldav";

pub fn routes(router: Router<DavState>) -> Router<DavState> {
    router
        .route("/calendars", any(handlers::calendar_handler))
        .route("/calendars/", any(handlers::calendar_handler))
        .route("/calendars/user", any(handlers::calendar_handler))
        .route("/calendars/user/", any(handlers::calendar_handler))
        .route("/calendars/user/:cal", any(handlers::calendar_handler))
        .route("/calendars/user/:cal/", any(handlers::calendar_handler))
        .route("/calendars/user/:cal/:name", any(handlers::calendar_handler))
}
