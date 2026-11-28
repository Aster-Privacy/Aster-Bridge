// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Aster Communications Inc.

import { describe, expect, it } from "vitest";

import en from "../i18n/en";
import {
  ACCOUNT_SETTINGS_URL,
  HELP_CENTER_URL,
  REPORT_BUG_URL,
  account_menu_greeting_key,
  account_menu_name,
  account_menu_plan_label_key,
} from "./account_menu";

const strings = en as Record<string, string>;

describe("account_menu_name", () => {
  it("prefers the display name", () => {
    expect(account_menu_name("Jordan Lee", "jordan@astermail.org")).toBe("Jordan Lee");
  });

  it("falls back to the address before the at sign", () => {
    expect(account_menu_name(null, "jordan@astermail.org")).toBe("jordan");
    expect(account_menu_name("   ", "jordan@astermail.org")).toBe("jordan");
  });

  it("returns an empty name with no account", () => {
    expect(account_menu_name(null, null)).toBe("");
  });
});

describe("account_menu_plan_label_key", () => {
  it("maps every paid tier to a translated label", () => {
    for (const tier of ["star", "nova", "supernova"] as const) {
      const key = account_menu_plan_label_key(tier);
      expect(key).not.toBeNull();
      expect(strings[key as string]).toBeTypeOf("string");
    }
  });

  it("shows no badge on the free plan", () => {
    expect(account_menu_plan_label_key(null)).toBeNull();
  });

  it("defines the badge description strings", () => {
    expect(strings.account_menu_plan_aria).toContain("{{plan}}");
    expect(strings.account_menu_plan_title).toContain("{{plan}}");
    expect(strings.account_menu_account_settings).toBeTypeOf("string");
  });
});

describe("account_menu_greeting_key", () => {
  it("follows the time of day", () => {
    expect(account_menu_greeting_key(2)).toBe("greeting_night");
    expect(account_menu_greeting_key(5)).toBe("greeting_morning");
    expect(account_menu_greeting_key(11)).toBe("greeting_morning");
    expect(account_menu_greeting_key(12)).toBe("greeting_afternoon");
    expect(account_menu_greeting_key(18)).toBe("greeting_evening");
    expect(account_menu_greeting_key(23)).toBe("greeting_evening");
  });

  it("uses greeting strings that exist", () => {
    for (let hour = 0; hour < 24; hour++) {
      expect(strings[account_menu_greeting_key(hour)]).toBeTypeOf("string");
    }
  });
});

describe("ACCOUNT_SETTINGS_URL", () => {
  it("opens the web account settings over HTTPS", () => {
    const url = new URL(ACCOUNT_SETTINGS_URL);
    expect(url.protocol).toBe("https:");
    expect(url.hostname).toBe("app.astermail.org");
    expect(url.pathname).toBe("/settings/account");
  });
});

describe("account menu help links", () => {
  it("open the help center and bug report pages over HTTPS", () => {
    for (const link of [HELP_CENTER_URL, REPORT_BUG_URL]) {
      const url = new URL(link);
      expect(url.protocol).toBe("https:");
      expect(url.hostname).toBe("astermail.org");
    }
    expect(new URL(HELP_CENTER_URL).pathname).toBe("/help");
    expect(new URL(REPORT_BUG_URL).pathname).toBe("/issue");
  });

  it("labels the menu actions to match the web app", () => {
    expect(strings.help_center).toBe("Help Center");
    expect(strings.report_bug).toBe("Report a Bug");
    expect(strings.sign_out).toBe("Log out");
  });
});
