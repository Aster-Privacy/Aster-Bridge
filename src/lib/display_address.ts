// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Aster Communications Inc.

export interface DisplayAddressPreference {
  display_sender_id: string | null;
  entitled: boolean;
}

export interface DisplayAddressIdentity {
  address: string;
  enabled: boolean;
  sender_id: string;
}

export interface ResolvedDisplayAddress {
  address: string;
  signs_in_as: string | null;
}

export function resolve_display_address(
  account_email: string,
  preference: DisplayAddressPreference | null,
  identities: readonly DisplayAddressIdentity[],
): ResolvedDisplayAddress {
  const fallback = { address: account_email, signs_in_as: null };
  if (!preference?.entitled || !preference.display_sender_id) return fallback;
  const wanted = preference.display_sender_id.toLowerCase();
  const match = identities.find((identity) => identity.enabled && identity.sender_id.toLowerCase() === wanted);
  const address = match?.address.trim();
  if (!address || address.toLowerCase() === account_email.toLowerCase()) return fallback;
  return { address, signs_in_as: account_email };
}

export const DISPLAY_ADDRESS_FOCUS_INTERVAL_MS = 60_000;
export const DISPLAY_IDENTITY_CACHE_MS = 600_000;

export function identity_cache_fresh(fetched_at_ms: number, now_ms: number): boolean {
  return now_ms - fetched_at_ms < DISPLAY_IDENTITY_CACHE_MS;
}

export function focus_refresh_due(last_refresh_ms: number | null, now_ms: number): boolean {
  return last_refresh_ms === null || now_ms - last_refresh_ms >= DISPLAY_ADDRESS_FOCUS_INTERVAL_MS;
}

export function needs_identity_refresh(
  preference: DisplayAddressPreference | null,
  cached: readonly DisplayAddressIdentity[] | null,
  already_refetched: ReadonlySet<string>,
): boolean {
  if (!cached) return true;
  if (!preference?.entitled || !preference.display_sender_id) return false;
  const wanted = preference.display_sender_id.toLowerCase();
  if (cached.some((identity) => identity.enabled && identity.sender_id.toLowerCase() === wanted)) return false;
  return !already_refetched.has(wanted);
}
