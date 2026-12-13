// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Aster Communications Inc.

import { describe, expect, it } from "vitest";

import en from "../i18n/en";
import { resolve_display_address, type DisplayAddressIdentity } from "./display_address";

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
    expect((en as Record<string, string>).signs_in_as).toBe("Signs in as {{email}}");
  });
});
