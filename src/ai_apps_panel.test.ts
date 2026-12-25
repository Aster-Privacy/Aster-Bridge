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

import { createElement, type ReactNode } from "react";
import { describe, expect, it, vi } from "vitest";
import { renderToStaticMarkup } from "react-dom/server";

vi.mock("@aster/ui", () => {
  const plain = ({ children }: { children?: ReactNode }) => createElement("div", null, children);
  const Button = ({ children, disabled, "aria-label": name }: { children?: ReactNode; disabled?: boolean; "aria-label"?: string }) =>
    createElement("button", { disabled, "aria-label": name }, children);
  const IslandRow = ({ className, description, label, toggle, trailing }: { className?: string; description?: ReactNode; label?: ReactNode; toggle?: { aria_label: string }; trailing?: ReactNode }) =>
    createElement("div", { className }, label, description, toggle && createElement("input", { "aria-label": toggle.aria_label }), trailing);
  const IslandEmpty = ({ description, title }: { description?: ReactNode; title?: ReactNode }) => createElement("div", null, title, description);
  return {
    Button,
    IslandEmpty,
    IslandRow,
    IslandSection: plain,
    Modal: () => null,
    ModalActions: plain,
    ModalBody: plain,
    Select: plain,
    SelectContent: plain,
    SelectItem: plain,
    SelectTrigger: plain,
    SelectValue: () => null,
    UnderlineTabs: () => null,
  };
});

import "./i18n";
import type { AiApp, AiAppsOverview } from "./api";
import { AppDetails, AppsPage, BlockedPage } from "./ai_apps_panel";
import { ConfirmActions, StaleLine } from "./ai_apps_parts";

const app: AiApp = {
  id: "a", name: "Claude", mode: "ask", abilities: ["read"], created_at: 1, last_used_at: null, always_allowed: ["rosa@friends.test"],
};
const overview: AiAppsOverview = {
  on: true,
  running: true,
  hides_codes: false,
  introduced: true,
  blocks: [{ id: 1, kind: "sender", value: "bank.test", name: "bank.test", app_id: null, app: null }],
  apps: [app],
};
const nothing = () => undefined;
const change = async () => true;
const tools = { toast: nothing, copy: async () => undefined, relative_time: () => "today" };
const blocked_page = (changes: Partial<AiAppsOverview>) =>
  renderToStaticMarkup(createElement(BlockedPage, { overview: { ...overview, ...changes }, change }));
const apps_page = (changes: Partial<AiAppsOverview>) =>
  renderToStaticMarkup(createElement(AppsPage, {
    overview: { ...overview, ...changes },
    known: [{ id: "cursor", name: "Cursor", also: [], found: true }],
    change,
    tools,
    on_open: nothing,
    on_connect: nothing,
  }));

describe("names for screen readers", () => {
  it("names the switch for sign-in codes by what it does", () => {
    expect(blocked_page({})).toContain('aria-label="Hide sign-in codes"');
  });

  it("says what each Remove and Connect button is for", () => {
    const details = createElement(AppDetails, { app, change, tools, on_back: nothing });
    expect(renderToStaticMarkup(details)).toContain('aria-label="Remove rosa@friends.test"');
    expect(blocked_page({})).toContain('aria-label="Remove bank.test"');
    expect(apps_page({})).toContain('aria-label="Connect Cursor"');
  });
});

describe("the page of one app", () => {
  it("keeps the access menu from shrinking over its description", () => {
    const details = createElement(AppDetails, { app, change, tools, on_back: nothing });
    expect(renderToStaticMarkup(details)).toMatch(/class="[^"]*:last-child\]:shrink-0[^"]*">Access/);
  });
});

describe("the blocked mail page", () => {
  it("doesn't claim that apps see all mail while codes are hidden", () => {
    expect(blocked_page({ blocks: [], hides_codes: false })).toContain("can see all your mail.");
    const hidden = blocked_page({ blocks: [], hides_codes: true });
    expect(hidden).not.toContain("can see all your mail.");
    expect(hidden).toContain("except emails that look like");
  });
});

describe("the apps page", () => {
  it("says when apps can't connect to a running Bridge", () => {
    expect(apps_page({})).toContain("can use your mail while Aster Bridge is running");
    expect(apps_page({ running: false })).toContain("Aster Bridge is off");
    const failed = apps_page({ running: false, door_failed: true });
    expect(failed).toContain("connect right now");
    expect(failed).not.toContain("Aster Bridge is off");
  });
});

describe("a dialog that is working", () => {
  const actions = (busy: boolean) =>
    renderToStaticMarkup(createElement(ConfirmActions, { busy, on_cancel: nothing, on_confirm: nothing, children: "Disconnect" }));

  it("turns Cancel off until it finishes", () => {
    expect(actions(false)).not.toContain("disabled");
    expect(actions(true)).toContain('<button disabled="">Cancel</button>');
  });
});

describe("a refresh that keeps failing", () => {
  const line = (misses: number) => renderToStaticMarkup(createElement(StaleLine, { misses, on_retry: nothing }));

  it("says so after the second failure in a row", () => {
    expect(line(0)).toBe("");
    expect(line(1)).toBe("");
    expect(line(2)).toContain("out of date");
    expect(line(2)).toContain("Try again");
  });
});

describe("an app whose settings lead elsewhere", () => {
  it("needs to be connected again", () => {
    expect(apps_page({ apps: [{ ...app, set_up: false }] })).toContain("Needs to be connected again");
    expect(apps_page({ apps: [{ ...app, set_up: true }] })).not.toContain("Needs to be connected again");
  });
});
