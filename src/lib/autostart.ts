// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Aster Communications Inc.

export type StartupProblem = { key: string; type: "error" | "info"; duration: number };

export function startup_problem(error: unknown, is_windows: boolean): StartupProblem {
  if (error === "autostart_machine_wide" && is_windows) {
    return { key: "toast_autolaunch_failed_machine_wide", type: "info", duration: 8000 };
  }
  const key = error === "autostart_access_denied" ? "toast_autolaunch_failed_access_denied" : "toast_autolaunch_failed";
  return { key, type: "error", duration: 5000 };
}
