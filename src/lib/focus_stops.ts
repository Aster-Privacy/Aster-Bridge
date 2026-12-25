// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Aster Communications Inc.

export function next_stop<T>(stops: T[], active: T | null, back: boolean): T | null {
  const at = stops.indexOf(active as T);
  const leaving = at < 0 || at === (back ? 0 : stops.length - 1);
  if (!leaving) return null;
  return stops[back ? stops.length - 1 : 0] ?? null;
}
