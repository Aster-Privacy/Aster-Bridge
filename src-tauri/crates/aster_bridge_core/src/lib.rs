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
pub mod accept;
pub mod address;
pub mod account_state;
pub mod api_client;
pub mod atomic_file;
pub mod auth;
pub mod calendar;
pub mod cert_trust;
pub mod config;
pub mod conn_limit;
pub mod crypto;
pub mod data_owner;
pub mod dav;
pub mod db;
pub mod diagnostics;
pub mod error;
pub mod events;
pub mod folder_ops;
pub mod folders;
pub mod guard;
mod html_text;
pub mod http_listener;
pub mod ics;
pub mod imap;
pub mod jmap;
pub mod list_unsubscribe;
pub mod mcp;
pub mod message_render;
pub mod network;
pub mod ops;
pub mod outbox;
pub mod parsed_mail;
pub mod pop3;
pub mod port_picker;
pub mod protocol_text;
#[cfg(test)]
mod protocol_harness;
pub mod runtime;
pub mod secrets;
pub mod shutdown;
pub mod sign_in_notice;
pub mod smtp;
pub mod sync;
pub mod system_tools;
pub mod tag_ops;
pub mod tags;
pub mod threading;
pub mod tls;
pub mod tls_pinning;
