// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Aster Communications Inc.

export type LinkView = "dashboard" | "guard_pending" | "reconnecting" | "setup";

export type LinkAttention = "keystore" | "sign_in" | null;

export interface LinkStatus {
  enrolled: boolean;
  guard_pending: boolean;
  linked: boolean;
}

export function choose_link_view(
  status: LinkStatus | null,
  was_linked: boolean,
  link_requested: boolean,
): LinkView {
  if (status === null) {
    return was_linked && !link_requested ? "reconnecting" : "setup";
  }
  if (status.enrolled) return "dashboard";
  if (status.guard_pending) return "guard_pending";
  if (status.linked && !link_requested) return "reconnecting";
  return "setup";
}

export function link_attention_from_status(value: unknown): LinkAttention {
  return value === "keystore" || value === "sign_in" ? value : null;
}
