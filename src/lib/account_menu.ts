// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Aster Communications Inc.

export const ACCOUNT_SETTINGS_URL = "https://app.astermail.org/settings/account";
export const HELP_CENTER_URL = "https://astermail.org/help";
export const REPORT_BUG_URL = "https://astermail.org/issue";

export type AccountMenuTier = "star" | "nova" | "supernova";

const PLAN_LABEL_KEYS: Record<AccountMenuTier, string> = {
  star: "account_menu_plan_star",
  nova: "account_menu_plan_nova",
  supernova: "account_menu_plan_supernova",
};

export function account_menu_name(display_name: string | null, email: string | null): string {
  const trimmed = display_name?.trim();
  if (trimmed) return trimmed;
  return email?.split("@")[0] ?? "";
}

export function account_menu_plan_label_key(tier: AccountMenuTier | null): string | null {
  return tier ? PLAN_LABEL_KEYS[tier] : null;
}

export function account_menu_greeting_key(hour: number): string {
  if (hour < 5) return "greeting_night";
  if (hour < 12) return "greeting_morning";
  if (hour < 18) return "greeting_afternoon";
  return "greeting_evening";
}
