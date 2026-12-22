// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Aster Communications Inc.

export interface KeyNotice {
  visible: string[];
  dismissed: ReadonlySet<string>;
}

export function hide_dismissed_keys(pending: string[], dismissed: ReadonlySet<string>): KeyNotice {
  return {
    visible: pending.filter((key) => !dismissed.has(key)),
    dismissed: new Set(pending.filter((key) => dismissed.has(key))),
  };
}
