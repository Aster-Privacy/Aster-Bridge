// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Aster Communications Inc.

import { afterEach, describe, expect, it, vi } from "vitest";

const { invoke } = vi.hoisted(() => ({ invoke: vi.fn() }));
vi.mock("@tauri-apps/api/core", () => ({ invoke }));

import { dismiss_unverified_recipient_keys } from "../api";
import { hide_dismissed_keys } from "./key_notice";

afterEach(() => {
  invoke.mockReset();
});

describe("hide_dismissed_keys", () => {
  it("shows every pending key when nothing was dismissed", () => {
    expect(hide_dismissed_keys(["a", "b"], new Set()).visible).toEqual(["a", "b"]);
  });

  it("shows a key that arrived after the dismissal and keeps the dismissed one hidden", () => {
    const notice = hide_dismissed_keys(["a", "b"], new Set(["a"]));
    expect(notice.visible).toEqual(["b"]);
    expect([...notice.dismissed]).toEqual(["a"]);
  });

  it("shows a key again when it is raised again after it was cleared", () => {
    const cleared = hide_dismissed_keys([], new Set(["a"]));
    expect(cleared.dismissed.size).toBe(0);
    expect(hide_dismissed_keys(["a"], cleared.dismissed).visible).toEqual(["a"]);
  });
});

describe("dismiss_unverified_recipient_keys", () => {
  it("sends only the keys that were shown", async () => {
    invoke.mockResolvedValue(undefined);
    await dismiss_unverified_recipient_keys(["a", "b"]);
    expect(invoke).toHaveBeenCalledWith("dismiss_unverified_recipient_keys", { shown: ["a", "b"] });
  });
});
