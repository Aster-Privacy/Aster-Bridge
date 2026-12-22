//
// Aster Communications Inc.
//
// Copyright (c) 2026 Aster Communications Inc.
//
// SPDX-License-Identifier: AGPL-3.0-or-later
//
pub mod email;
pub mod email_import;
pub mod identity;
pub mod mailbox;
pub mod snippet;
pub mod submission;
pub mod thread;

/// Advertised as maxObjectsInGet in the Session; every /get method refuses more ids.
pub const MAX_OBJECTS_IN_GET: usize = 500;
/// Advertised as maxObjectsInSet in the Session; /set methods and Email/import
/// refuse more objects in one call.
pub const MAX_OBJECTS_IN_SET: usize = 500;
