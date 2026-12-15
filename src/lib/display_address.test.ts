// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Aster Communications Inc.

import { describe, expect, it } from "vitest";

import en from "../i18n/en";
import {
  DISPLAY_ADDRESS_FOCUS_INTERVAL_MS,
  DISPLAY_IDENTITY_CACHE_MS,
  focus_refresh_due,
  identity_cache_fresh,
  needs_identity_refresh,
  resolve_display_address,
  type DisplayAddressIdentity,
} from "./display_address";

const account = "jordan@aster.cx";

const identities: DisplayAddressIdentity[] = [
  { address: account, enabled: true, sender_id: "primary" },
  { address: "hello@jordan.dev", enabled: true, sender_id: "domain-7d1c9a2e-0b44-4d8e-9f10-2c3b4a5d6e7f" },
  { address: "shop.jordan@aster.cx", enabled: true, sender_id: "3f6b2c1d-8e9a-4b7c-a1d2-e3f4a5b6c7d8" },
  { address: "old.jordan@aster.cx", enabled: false, sender_id: "9a8b7c6d-5e4f-4a3b-8c2d-1e0f9a8b7c6d" },
];

describe("resolve_display_address", () => {
  it("shows the alias for an alias id", () => {
    expect(
      resolve_display_address(account, { display_sender_id: "3f6b2c1d-8e9a-4b7c-a1d2-e3f4a5b6c7d8", entitled: true }, identities),
    ).toEqual({ address: "shop.jordan@aster.cx", signs_in_as: account });
  });

  it("shows the domain address for a domain- id", () => {
    expect(
      resolve_display_address(account, { display_sender_id: "domain-7d1c9a2e-0b44-4d8e-9f10-2c3b4a5d6e7f", entitled: true }, identities),
    ).toEqual({ address: "hello@jordan.dev", signs_in_as: account });
  });

  it("matches ids without regard to case", () => {
    expect(
      resolve_display_address(account, { display_sender_id: "3F6B2C1D-8E9A-4B7C-A1D2-E3F4A5B6C7D8", entitled: true }, identities).address,
    ).toBe("shop.jordan@aster.cx");
  });

  it("falls back to the account address when the id is not found", () => {
    expect(
      resolve_display_address(account, { display_sender_id: "domain-missing", entitled: true }, identities),
    ).toEqual({ address: account, signs_in_as: null });
  });

  it("falls back to the account address for a disabled identity", () => {
    expect(
      resolve_display_address(account, { display_sender_id: "9a8b7c6d-5e4f-4a3b-8c2d-1e0f9a8b7c6d", entitled: true }, identities),
    ).toEqual({ address: account, signs_in_as: null });
  });

  it("falls back to the account address when not entitled", () => {
    expect(
      resolve_display_address(account, { display_sender_id: "3f6b2c1d-8e9a-4b7c-a1d2-e3f4a5b6c7d8", entitled: false }, identities),
    ).toEqual({ address: account, signs_in_as: null });
  });

  it("falls back to the account address when the id is null or the preference is missing", () => {
    expect(resolve_display_address(account, { display_sender_id: null, entitled: true }, identities)).toEqual({
      address: account,
      signs_in_as: null,
    });
    expect(resolve_display_address(account, null, identities)).toEqual({ address: account, signs_in_as: null });
  });

  it("shows no extra line when the chosen identity is the account address", () => {
    expect(
      resolve_display_address(account, { display_sender_id: "primary", entitled: true }, identities),
    ).toEqual({ address: account, signs_in_as: null });
  });

  it("has an English string for the sign-in line", () => {
    expect((en as Record<string, string>).signs_in_as).toBe("Aster address: {{email}}");
  });
});

describe("display address refresh pacing", () => {
  it("refreshes on the first focus and then at most once a minute", () => {
    expect(focus_refresh_due(null, 1_000)).toBe(true);
    expect(focus_refresh_due(1_000, 1_000 + DISPLAY_ADDRESS_FOCUS_INTERVAL_MS - 1)).toBe(false);
    expect(focus_refresh_due(1_000, 1_000 + DISPLAY_ADDRESS_FOCUS_INTERVAL_MS)).toBe(true);
  });

  it("keeps the identity list for ten minutes", () => {
    expect(identity_cache_fresh(0, DISPLAY_IDENTITY_CACHE_MS - 1)).toBe(true);
    expect(identity_cache_fresh(0, DISPLAY_IDENTITY_CACHE_MS)).toBe(false);
  });

  it("fetches identities when nothing is cached", () => {
    expect(needs_identity_refresh(null, null, new Set())).toBe(true);
  });

  it("reuses the cache when the chosen address is in it", () => {
    expect(
      needs_identity_refresh(
        { display_sender_id: "3F6B2C1D-8E9A-4B7C-A1D2-E3F4A5B6C7D8", entitled: true },
        identities,
        new Set(),
      ),
    ).toBe(false);
  });

  it("reuses the cache when no address is chosen or the plan lacks it", () => {
    expect(needs_identity_refresh({ display_sender_id: null, entitled: true }, identities, new Set())).toBe(false);
    expect(
      needs_identity_refresh({ display_sender_id: "new-alias", entitled: false }, identities, new Set()),
    ).toBe(false);
  });

  it("refetches once for an address missing from the cache", () => {
    const preference = { display_sender_id: "New-Alias", entitled: true };
    expect(needs_identity_refresh(preference, identities, new Set())).toBe(true);
    expect(needs_identity_refresh(preference, identities, new Set(["new-alias"]))).toBe(false);
  });

  it("refetches once for an address the cache has as disabled", () => {
    const preference = { display_sender_id: "9a8b7c6d-5e4f-4a3b-8c2d-1e0f9a8b7c6d", entitled: true };
    expect(needs_identity_refresh(preference, identities, new Set())).toBe(true);
    expect(
      needs_identity_refresh(preference, identities, new Set(["9a8b7c6d-5e4f-4a3b-8c2d-1e0f9a8b7c6d"])),
    ).toBe(false);
  });
});
