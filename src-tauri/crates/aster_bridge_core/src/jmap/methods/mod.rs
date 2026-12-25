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

pub const MAX_OBJECTS_IN_GET: usize = 500;
pub const MAX_OBJECTS_IN_SET: usize = 500;
pub const MAX_CHANGES: usize = 500;

/// The `maxChanges` argument of a `/changes` call (RFC 8620 5.2): absent or
/// null means the server's own cap, otherwise a positive integer, lowered to
/// that cap if it is larger.
pub(crate) fn max_changes_arg(
    args: &serde_json::Value,
) -> Result<usize, crate::jmap::dispatcher::MethodError> {
    match args.get("maxChanges") {
        None | Some(serde_json::Value::Null) => Ok(MAX_CHANGES),
        Some(v) => match v.as_u64() {
            Some(n) if n >= 1 => Ok(n.min(MAX_CHANGES as u64) as usize),
            _ => Err(crate::jmap::dispatcher::MethodError::invalid_args(
                "maxChanges must be a positive integer",
            )),
        },
    }
}
