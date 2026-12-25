// SPDX-License-Identifier: AGPL-3.0-or-later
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

import { afterEach, describe, expect, it, vi } from "vitest";

import { check_for_update, download_and_install, is_desktop_runtime, updates_managed_externally, updates_supported } from "./updater";

const steps: string[] = [];
let install_fails = false;
let relaunch_fails = false;
let was_running = true;

vi.mock("@tauri-apps/plugin-updater", () => ({
  check: async () => ({
    version: "2.0.0",
    currentVersion: "1.0.0",
    download: async () => void steps.push("download"),
    install: async () => {
      steps.push("install");
      if (install_fails) throw new Error("install_failed");
    },
    downloadAndInstall: async () => void steps.push("download and install"),
  }),
}));
vi.mock("@tauri-apps/plugin-process", () => ({
  relaunch: async () => {
    steps.push("relaunch");
    if (relaunch_fails) throw new Error("relaunch_failed");
  },
}));
vi.mock("@/api", () => ({
  finish_work: async () => {
    steps.push("finish work");
    return was_running;
  },
  start_bridge: async () => void steps.push("start again"),
}));

afterEach(() => {
  vi.unstubAllGlobals();
  steps.length = 0;
  install_fails = false;
  relaunch_fails = false;
  was_running = true;
});

describe("download_and_install", () => {
  it("finishes running work before the app is replaced", async () => {
    vi.stubGlobal("window", { __TAURI_INTERNALS__: {} });
    await download_and_install();
    expect(steps).toEqual(["download", "finish work", "install", "relaunch"]);
  });

  it("starts Bridge again when the update can't be installed", async () => {
    vi.stubGlobal("window", { __TAURI_INTERNALS__: {} });
    install_fails = true;
    await expect(download_and_install()).rejects.toThrow("install_failed");
    expect(steps).toEqual(["download", "finish work", "install", "start again"]);
  });

  it("starts Bridge again when the app can't restart itself", async () => {
    vi.stubGlobal("window", { __TAURI_INTERNALS__: {} });
    relaunch_fails = true;
    await expect(download_and_install()).rejects.toThrow("relaunch_failed");
    expect(steps).toEqual(["download", "finish work", "install", "relaunch", "start again"]);
  });

  it("leaves a stopped Bridge stopped when the update can't be installed", async () => {
    vi.stubGlobal("window", { __TAURI_INTERNALS__: {} });
    install_fails = true;
    was_running = false;
    await expect(download_and_install()).rejects.toThrow("install_failed");
    expect(steps).toEqual(["download", "finish work", "install"]);
  });
});

describe("updates_supported", () => {
  it("is off outside the desktop app", () => {
    vi.stubGlobal("window", {});
    expect(is_desktop_runtime()).toBe(false);
    expect(updates_supported()).toBe(false);
  });

  it("is on in the desktop app by default", () => {
    vi.stubGlobal("window", { __TAURI_INTERNALS__: {} });
    expect(updates_managed_externally()).toBe(false);
    expect(updates_supported()).toBe(true);
  });

  it("is off when a package manager handles updates", async () => {
    vi.stubGlobal("window", { __TAURI_INTERNALS__: {}, __ASTER_UPDATES_MANAGED__: true });
    expect(is_desktop_runtime()).toBe(true);
    expect(updates_managed_externally()).toBe(true);
    expect(updates_supported()).toBe(false);
    await expect(check_for_update()).resolves.toBeNull();
  });
});
