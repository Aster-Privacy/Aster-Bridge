// SPDX-License-Identifier: AGPL-3.0-or-later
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

use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, Ordering};

use aster_bridge_core::guard::pending;

pub fn held_activation(data_dir: &Path, signed_in: bool) -> Option<String> {
    if signed_in {
        return None;
    }
    pending::load(data_dir).map(|held| held.activates_at.to_rfc3339())
}

pub fn is_held(data_dir: &Path, signed_in: bool) -> bool {
    !signed_in && pending::load(data_dir).is_some()
}

pub struct SignInGeneration(AtomicU64);

impl SignInGeneration {
    pub const fn new() -> Self {
        Self(AtomicU64::new(0))
    }

    pub fn current(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }

    pub fn advance(&self) -> u64 {
        self.0.fetch_add(1, Ordering::SeqCst) + 1
    }

    pub fn is_current(&self, generation: u64) -> bool {
        self.current() == generation
    }
}

pub static SIGN_IN_GENERATION: SignInGeneration = SignInGeneration::new();

pub fn may_adopt(generation_current: bool, has_device_id: bool, signed_in: bool) -> bool {
    generation_current && has_device_id && !signed_in
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RestoreState {
    Idle,
    Reconnecting,
    NeedsAttention,
}

static RESTORE_STATE: AtomicU8 = AtomicU8::new(0);
static RESTORE_KEYSTORE_PROBLEM: AtomicBool = AtomicBool::new(false);

pub fn set_restore_state(state: RestoreState, keystore_problem: bool) {
    let value = match state {
        RestoreState::Idle => 0,
        RestoreState::Reconnecting => 1,
        RestoreState::NeedsAttention => 2,
    };
    RESTORE_KEYSTORE_PROBLEM.store(keystore_problem, Ordering::SeqCst);
    RESTORE_STATE.store(value, Ordering::SeqCst);
}

pub fn restore_state() -> RestoreState {
    match RESTORE_STATE.load(Ordering::SeqCst) {
        1 => RestoreState::Reconnecting,
        2 => RestoreState::NeedsAttention,
        _ => RestoreState::Idle,
    }
}

pub fn restore_keystore_problem() -> bool {
    RESTORE_KEYSTORE_PROBLEM.load(Ordering::SeqCst)
}

pub fn reconnecting(linked: bool, signed_in: bool, state: RestoreState) -> bool {
    linked && !signed_in && state == RestoreState::Reconnecting
}

pub fn link_attention(
    linked: bool,
    signed_in: bool,
    state: RestoreState,
    keystore_problem: bool,
) -> Option<&'static str> {
    if !linked || signed_in || state == RestoreState::Idle {
        return None;
    }
    if keystore_problem {
        return Some("keystore");
    }
    match state {
        RestoreState::NeedsAttention => Some("sign_in"),
        _ => None,
    }
}

pub fn tray_status_text(
    signed_in: bool,
    linked: bool,
    state: RestoreState,
    running: bool,
    pending: usize,
    port: u16,
) -> String {
    if !signed_in {
        return match (linked, state) {
            (true, RestoreState::Reconnecting) => "Bridge: Reconnecting…".to_string(),
            (true, RestoreState::NeedsAttention) => "Bridge: Needs your attention".to_string(),
            _ => "Bridge: Not signed in".to_string(),
        };
    }
    if running && pending > 0 {
        format!("Bridge: Running, {} message(s) waiting to send", pending)
    } else if running {
        format!("Bridge: Running on port {}", port)
    } else {
        "Bridge: Stopped".to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_linked_device_that_is_signing_in_reads_as_reconnecting() {
        assert!(reconnecting(true, false, RestoreState::Reconnecting));
        assert!(!reconnecting(true, true, RestoreState::Reconnecting));
        assert!(!reconnecting(false, false, RestoreState::Reconnecting));
        let text = tray_status_text(false, true, RestoreState::Reconnecting, false, 0, 1143);
        assert_eq!(text, "Bridge: Reconnecting…");
        let text = tray_status_text(false, true, RestoreState::NeedsAttention, false, 0, 1143);
        assert_eq!(text, "Bridge: Needs your attention");
        let text = tray_status_text(false, false, RestoreState::Idle, false, 0, 1143);
        assert_eq!(text, "Bridge: Not signed in");
    }

    #[test]
    fn a_stopped_restore_names_its_reason_only_while_linked_and_signed_out() {
        assert_eq!(link_attention(true, false, RestoreState::NeedsAttention, false), Some("sign_in"));
        assert_eq!(link_attention(true, false, RestoreState::NeedsAttention, true), Some("keystore"));
        assert_eq!(link_attention(true, false, RestoreState::Reconnecting, true), Some("keystore"));
        assert_eq!(link_attention(true, false, RestoreState::Reconnecting, false), None);
        assert_eq!(link_attention(true, true, RestoreState::NeedsAttention, false), None);
        assert_eq!(link_attention(false, false, RestoreState::NeedsAttention, false), None);
    }

    fn held_dir() -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        let record = serde_json::json!({
            "device_id": "6f2c1e64-0d55-4a8e-9a3b-2f6f7b0c9e11",
            "activates_at": "2030-01-01T10:00:00Z",
        });
        let saved: pending::PendingActivation = serde_json::from_value(record).unwrap();
        pending::save(dir.path(), &saved).unwrap();
        dir
    }

    #[test]
    fn a_held_device_reports_its_activation_time() {
        let dir = held_dir();
        assert_eq!(
            held_activation(dir.path(), false).as_deref(),
            Some("2030-01-01T10:00:00+00:00")
        );
        assert!(is_held(dir.path(), false));
    }

    #[test]
    fn a_signed_in_device_is_never_reported_as_held() {
        let dir = held_dir();
        assert_eq!(held_activation(dir.path(), true), None);
        assert!(!is_held(dir.path(), true));
        let empty = tempfile::tempdir().unwrap();
        assert_eq!(held_activation(empty.path(), false), None);
        assert!(!is_held(empty.path(), false));
    }

    #[test]
    fn a_newer_sign_in_makes_an_older_one_stale() {
        let generation = SignInGeneration::new();
        let first = generation.advance();
        assert!(generation.is_current(first));
        let second = generation.advance();
        assert!(!generation.is_current(first));
        assert!(generation.is_current(second));
    }

    #[test]
    fn only_the_current_sign_in_on_a_device_that_kept_its_id_adopts_a_session() {
        assert!(may_adopt(true, true, false));
        assert!(!may_adopt(false, true, false));
        assert!(!may_adopt(true, false, false));
        assert!(!may_adopt(true, true, true));
    }

    #[test]
    fn the_license_header_ends_with_a_blank_comment_line() {
        let source = include_str!("guard_status.rs").replace("\r\n", "\n");
        let header_end = source.find("use std::path::Path;").unwrap();
        assert!(source[..header_end].trim_end().ends_with("<https://www.gnu.org/licenses/>.\n//"));
    }
}
