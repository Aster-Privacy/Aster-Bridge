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

import { finish_work, start_bridge } from "@/api";

export interface UpdateInfo {
  version: string;
  current_version: string;
  notes?: string;
  date?: string;
}

const LAST_NOTIFIED_VERSION_KEY = "aster_bridge_last_notified_version";

export function is_desktop_runtime(): boolean {
  if (typeof window === "undefined") return false;
  const w = window as unknown as { __TAURI_INTERNALS__?: unknown };
  return Boolean(w.__TAURI_INTERNALS__);
}

export function updates_managed_externally(): boolean {
  if (typeof window === "undefined") return false;
  const w = window as unknown as { __ASTER_UPDATES_MANAGED__?: unknown };
  return w.__ASTER_UPDATES_MANAGED__ === true;
}

export function updates_supported(): boolean {
  return is_desktop_runtime() && !updates_managed_externally();
}

export function get_last_notified_version(): string | null {
  try {
    return localStorage.getItem(LAST_NOTIFIED_VERSION_KEY);
  } catch {
    return null;
  }
}

export function mark_version_notified(version: string): void {
  try {
    localStorage.setItem(LAST_NOTIFIED_VERSION_KEY, version);
  } catch {
    // Storage unavailable, notification will repeat next session.
  }
}

interface TauriUpdate {
  version: string;
  currentVersion: string;
  body?: string;
  date?: string;
  download: (
    on_event?: (event: {
      event: "Started" | "Progress" | "Finished";
      data?: { contentLength?: number; chunkLength?: number };
    }) => void,
    options?: { timeout?: number },
  ) => Promise<void>;
  install: () => Promise<void>;
  close?: () => Promise<void>;
}

const DOWNLOAD_TIMEOUT_MS = 30 * 60 * 1000;

let pending_update: TauriUpdate | null = null;

function remember_update(update: TauriUpdate | null): void {
  if (pending_update && pending_update !== update && pending_update.close) {
    pending_update.close().catch(() => undefined);
  }
  pending_update = update;
}

async function load_updater(): Promise<{ check: () => Promise<TauriUpdate | null> }> {
  const mod = await import("@tauri-apps/plugin-updater");
  return { check: mod.check as () => Promise<TauriUpdate | null> };
}

async function load_process(): Promise<{ relaunch: () => Promise<void> }> {
  const mod = await import("@tauri-apps/plugin-process");
  return { relaunch: mod.relaunch as () => Promise<void> };
}

export async function check_for_update(): Promise<UpdateInfo | null> {
  if (!updates_supported()) return null;
  const { check } = await load_updater();
  const result = await check();
  remember_update(result);
  if (!result) return null;
  return {
    version: result.version,
    current_version: result.currentVersion,
    notes: result.body,
    date: result.date,
  };
}

export type UpdatePhase = "downloading" | "installing";

export interface UpdateProgress {
  downloaded: number;
  total: number | null;
  phase: UpdatePhase;
}

export function update_progress_percent(progress: UpdateProgress): number | null {
  if (!progress.total || progress.total <= 0) return null;
  return Math.min(100, Math.max(0, Math.round((progress.downloaded / progress.total) * 100)));
}

export async function download_and_install(
  on_progress?: (progress: UpdateProgress) => void,
): Promise<void> {
  if (!updates_supported()) throw new Error("updates_managed_externally");
  let update = pending_update;
  if (!update) {
    const { check } = await load_updater();
    update = await check();
    remember_update(update);
  }
  if (!update) throw new Error("update_no_longer_available");
  let downloaded = 0;
  let total: number | null = null;
  let was_running = false;
  try {
    await update.download(
      (event) => {
        if (event.event === "Started") {
          total = event.data?.contentLength ?? null;
          downloaded = 0;
          on_progress?.({ downloaded, total, phase: "downloading" });
        } else if (event.event === "Progress") {
          downloaded += event.data?.chunkLength ?? 0;
          on_progress?.({ downloaded, total, phase: "downloading" });
        } else {
          on_progress?.({ downloaded: total ?? downloaded, total, phase: "installing" });
        }
      },
      { timeout: DOWNLOAD_TIMEOUT_MS },
    );
    was_running = await finish_work();
    await update.install();
    const { relaunch } = await load_process();
    await relaunch();
  } catch (caught) {
    remember_update(null);
    if (was_running) await start_bridge().catch(() => undefined);
    throw caught;
  }
}
