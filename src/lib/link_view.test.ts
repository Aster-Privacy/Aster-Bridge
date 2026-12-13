// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Aster Communications Inc.

import { describe, expect, it } from "vitest";

import { choose_link_view, link_attention_from_status } from "./link_view";

const linked_but_offline = { enrolled: false, guard_pending: false, linked: true };
const never_linked = { enrolled: false, guard_pending: false, linked: false };

describe("choose_link_view", () => {
  it("keeps a linked device on the reconnecting screen while it signs in after an update", () => {
    expect(choose_link_view(linked_but_offline, false, false)).toBe("reconnecting");
  });

  it("does not ask to link again when the status call fails for a linked device", () => {
    expect(choose_link_view(null, true, false)).toBe("reconnecting");
  });

  it("shows the link screen only for an unlinked device or when the user asks for it", () => {
    expect(choose_link_view(never_linked, false, false)).toBe("setup");
    expect(choose_link_view(null, false, false)).toBe("setup");
    expect(choose_link_view(linked_but_offline, true, true)).toBe("setup");
  });

  it("goes to the dashboard once signed in and to the wait screen while held", () => {
    expect(choose_link_view({ ...linked_but_offline, enrolled: true }, true, true)).toBe("dashboard");
    expect(choose_link_view({ ...linked_but_offline, guard_pending: true }, true, false)).toBe("guard_pending");
  });
});

describe("link_attention_from_status", () => {
  it("accepts only the known reasons", () => {
    expect(link_attention_from_status("keystore")).toBe("keystore");
    expect(link_attention_from_status("sign_in")).toBe("sign_in");
    expect(link_attention_from_status("other")).toBeNull();
    expect(link_attention_from_status(undefined)).toBeNull();
  });
});
