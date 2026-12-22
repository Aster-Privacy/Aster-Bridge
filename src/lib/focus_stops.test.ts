// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Aster Communications Inc.

import { describe, expect, it } from "vitest";
import { next_stop } from "./focus_stops";

const stops = ["mode", "cancel", "connect"];

describe("moving through a dialog with Tab", () => {
  it("goes around at both ends and lets the browser move in between", () => {
    expect(next_stop(stops, "connect", false)).toBe("mode");
    expect(next_stop(stops, "mode", true)).toBe("connect");
    expect(next_stop(stops, "cancel", false)).toBeNull();
    expect(next_stop(stops, "cancel", true)).toBeNull();
  });

  it("comes back into the dialog when focus is outside it", () => {
    expect(next_stop(stops, "the page behind", false)).toBe("mode");
    expect(next_stop(stops, null, false)).toBe("mode");
    expect(next_stop(stops, null, true)).toBe("connect");
  });

  it("has nowhere to go when nothing can be pressed", () => {
    expect(next_stop([], null, false)).toBeNull();
  });
});
