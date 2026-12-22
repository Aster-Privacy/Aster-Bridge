// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Aster Communications Inc.

import { describe, expect, it } from "vitest";
import en from "@/i18n/en";
import { startup_problem } from "@/lib/autostart";

describe("startup_problem", () => {
  it("explains a setting that is shared by everyone on a Windows computer", () => {
    expect(startup_problem("autostart_machine_wide", true)).toEqual({ key: "toast_autolaunch_failed_machine_wide", type: "info", duration: 8000 });
  });

  it("doesn't mention the Windows setting on other systems", () => {
    expect(startup_problem("autostart_machine_wide", false).key).toBe("toast_autolaunch_failed");
  });

  it("explains a refused change", () => {
    expect(startup_problem("autostart_access_denied", true)).toEqual({ key: "toast_autolaunch_failed_access_denied", type: "error", duration: 5000 });
  });

  it("has a message for anything else", () => {
    expect(startup_problem(new Error("no"), true)).toEqual({ key: "toast_autolaunch_failed", type: "error", duration: 5000 });
  });

  it("uses only messages that exist", () => {
    for (const error of ["autostart_machine_wide", "autostart_access_denied", null]) {
      expect(en).toHaveProperty(startup_problem(error, true).key);
    }
  });
});
