//
// Aster Communications Inc.
//
// Copyright (c) 2026 Aster Communications Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later
//
pub mod caldav;
pub mod http_util;
pub mod server;
pub mod store;
pub mod vcard;
pub mod vcard_links;
pub mod xml;

#[cfg(test)]
pub(crate) mod caldav_flows_tests;
