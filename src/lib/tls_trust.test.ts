//
// Aster Communications Inc.
//
// Copyright (c) 2026 Aster Communications Inc.
//
// This file is part of this project.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU Affero General Public License for more details.
//
// You should have received a copy of the GNU Affero General Public License
// along with this program. If not, see <https://www.gnu.org/licenses/>.
//

import { describe, expect, it } from "vitest";

import en from "../i18n/en";
import { tls_trust_message, tls_trust_visible } from "./tls_trust";

describe("tls_trust_message", () => {
  it("confirms a new trust setting", () => {
    expect(tls_trust_message({ trusted: true, already_trusted: false, error: null })).toEqual({
      key: "tls_trust_toast_done",
      tone: "success",
    });
  });

  it("says when the certificate was already trusted", () => {
    expect(tls_trust_message({ trusted: true, already_trusted: true, error: null }).key).toBe("tls_trust_toast_already");
  });

  it("treats a canceled password prompt as information, not an error", () => {
    expect(tls_trust_message({ trusted: false, already_trusted: false, error: "canceled" })).toEqual({
      key: "tls_trust_toast_canceled",
      tone: "info",
    });
  });

  it("maps every known error code and falls back for unknown ones", () => {
    expect(tls_trust_message({ trusted: false, already_trusted: false, error: "unsupported" }).key).toBe("tls_trust_toast_unsupported");
    expect(tls_trust_message({ trusted: false, already_trusted: false, error: "not_bridge_cert" }).key).toBe("tls_trust_toast_not_bridge_cert");
    for (const code of ["failed", "not_trusted", "unreadable", "something_new", null]) {
      expect(tls_trust_message({ trusted: false, already_trusted: false, error: code })).toEqual({
        key: "tls_trust_toast_failed",
        tone: "error",
      });
    }
  });

  it("has an English string for every message", () => {
    const results = [
      { trusted: true, already_trusted: false, error: null },
      { trusted: true, already_trusted: true, error: null },
      ...["canceled", "unsupported", "not_bridge_cert", "failed"].map((error) => ({ trusted: false, already_trusted: false, error })),
    ];
    for (const result of results) {
      const text = en[tls_trust_message(result).key];
      expect(text.length).toBeGreaterThan(0);
      expect(text).not.toMatch(/[!\u2014]/);
    }
  });
});

describe("tls_trust_visible", () => {
  it("shows the trust step only where the app can trust the certificate", () => {
    expect(tls_trust_visible(null)).toBe(false);
    expect(tls_trust_visible({ supported: false, trusted: false })).toBe(false);
    expect(tls_trust_visible({ supported: true, trusted: false })).toBe(true);
    expect(tls_trust_visible({ supported: true, trusted: true })).toBe(true);
  });
});
