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
