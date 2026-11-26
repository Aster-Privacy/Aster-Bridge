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
