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

import { useState, useEffect, useCallback, useMemo, useRef } from "react";
import type { ReactNode } from "react";
import { useTranslation } from "react-i18next";
import { motion, AnimatePresence, useReducedMotion } from "framer-motion";
import { CheckIcon, XMarkIcon, InformationCircleIcon, ExclamationTriangleIcon, ExclamationCircleIcon, ArrowDownTrayIcon, SignalIcon, SignalSlashIcon, InboxArrowDownIcon, PaperAirplaneIcon, GlobeAltIcon, LockClosedIcon, Cog6ToothIcon, EnvelopeIcon, LifebuoyIcon, ServerStackIcon, WrenchScrewdriverIcon, AdjustmentsHorizontalIcon, UserGroupIcon, TagIcon } from "@heroicons/react/24/outline";
import {
  ArrowRightStartOnRectangleIcon as SolidArrowRightStartOnRectangleIcon,
  ExclamationTriangleIcon as SolidExclamationTriangleIcon,
  QuestionMarkCircleIcon as SolidQuestionMarkCircleIcon,
} from "@heroicons/react/24/solid";
import i18next from "./i18n";
import * as api from "@/api";
import type { BridgeServices, ConnectionInfo, GuardPending, HistoryProgress, ImportProgress, InsecureSignIn, PortConflict, ProvisionBundle } from "@/api";
import {
  apply_preferences,
  normalize_preferences,
  read_cached_preferences,
  write_cached_preferences,
  clear_cached_preferences,
  default_resolved_preferences,
  get_toast_position,
  on_toast_position_change,
  invalidate_preferences_sync,
  current_sync_generation,
} from "@/lib/theme_sync";
import {
  check_for_update,
  get_last_notified_version,
  mark_version_notified,
  updates_supported,
  type UpdateInfo,
} from "./updater";
import { UpdateCard } from "./update_card";
import { use_update_installer } from "./use_update_installer";
import { writeText as clipboard_write_text, readText as clipboard_read_text } from "@tauri-apps/plugin-clipboard-manager";
import { notify_native, should_notify_activation } from "@/notify";
import { GuardPendingPanel } from "./guard_pending_panel";
import { ReconnectingPanel } from "./reconnecting_panel";
import { choose_link_view, type LinkAttention } from "@/lib/link_view";
import { hide_dismissed_keys } from "@/lib/key_notice";
import { BridgeWordmark } from "./bridge_wordmark";
import { listen_tauri } from "@/lib/tauri_events";
import { parse_provision_link, request_provision_bundle } from "@/lib/provision_flow";
import { HEX_COLOR, get_avatar_color, get_contrast_text, get_initials } from "@/lib/profile_palette";
import { HeaderSearch } from "./header_search";
import { SETTINGS_SEARCH_CLIENTS, app_password_entries, type SettingsSearchGroup } from "@/lib/settings_search";
import { connection_card_state, latest_client_activity, service_lines, uptime_parts } from "@/lib/connection_status";
import { tls_trust_message, tls_trust_visible } from "@/lib/tls_trust";
import {
  Button,
  UpgradeBtn,
  Modal,
  ModalBody,
  ModalActions,
  IslandSection,
  IslandRow,
  IslandEmpty,
  SettingNote,
  Switch,
  Select,
  SelectTrigger,
  SelectValue,
  SelectContent,
  SelectItem,
  Popover,
  PopoverTrigger,
  PopoverContent,
  PlanBadgeView,
  plan_badge_tier,
} from "@aster/ui";
import { ACCOUNT_SETTINGS_URL, HELP_CENTER_URL, REPORT_BUG_URL, account_menu_greeting_key, account_menu_name, account_menu_plan_label_key } from "@/lib/account_menu";
import {
  focus_refresh_due,
  identity_cache_fresh,
  needs_identity_refresh,
  resolve_display_address,
  type DisplayAddressIdentity,
  type ResolvedDisplayAddress,
} from "@/lib/display_address";

type SyncProgress = {
  folder: string;
  done: number;
  total: number;
  folder_done?: number;
  folder_total?: number;
  history?: boolean;
};

function history_as_sync_progress(p: HistoryProgress | null): SyncProgress | null {
  if (!p || !p.active || p.total <= 0) return null;
  return { folder: "", done: 0, total: 1, folder_done: p.indexed, folder_total: p.total, history: true };
}

function sync_bar_fraction(p: SyncProgress): number {
  if (p.total <= 0) return 0;
  const within =
    p.folder_total && p.folder_total > 0
      ? Math.min(p.folder_done ?? 0, p.folder_total) / p.folder_total
      : 0;
  return Math.min(1, (p.done + within) / p.total);
}

function format_elapsed(ms: number): string {
  const total_seconds = Math.max(0, Math.floor(ms / 1000));
  const hours = Math.floor(total_seconds / 3600);
  const minutes = Math.floor((total_seconds % 3600) / 60);
  if (hours > 0) return i18next.t("elapsed_hours_minutes", { hours, minutes });
  if (minutes > 0) return i18next.t("elapsed_minutes", { minutes });
  return i18next.t("elapsed_seconds", { seconds: total_seconds });
}

function ImportPanel({ progress, on_dismiss }: { progress: ImportProgress; on_dismiss: () => void }) {
  const { t } = useTranslation();
  const [now, set_now] = useState(() => Date.now());
  const samples = useRef<{ at: number; count: number }[]>([]);

  useEffect(() => {
    if (!progress.active) return;
    const timer = setInterval(() => set_now(Date.now()), 1000);
    return () => clearInterval(timer);
  }, [progress.active]);

  useEffect(() => {
    const at = Date.now();
    const buffer = samples.current;
    buffer.push({ at, count: progress.imported + progress.duplicates });
    while (buffer.length > 0 && at - buffer[0].at > 120_000) buffer.shift();
  }, [progress.imported, progress.duplicates]);

  if (!progress.active) {
    return (
      <div className="aster_island mb-4 flex items-center justify-between gap-3 px-4 py-3">
        <div className="flex items-center gap-2 min-w-0">
          <CheckIcon className="w-4 h-4 flex-shrink-0 text-brand" />
          <p className="text-xs text-txt-primary truncate">
            {t("import_finished_summary", { count: progress.imported })}
            {progress.duplicates > 0 && ` ${t("import_duplicates_skipped", { count: progress.duplicates })}`}
          </p>
        </div>
        <button type="button" onClick={on_dismiss} className="press_scale flex-shrink-0 p-1 -m-1 rounded-full text-txt-muted hover:text-txt-primary" aria-label={t("import_dismiss")}>
          <XMarkIcon className="w-4 h-4" />
        </button>
      </div>
    );
  }

  const total = progress.imported + progress.duplicates;
  const buffer = samples.current;
  let rate = 0;
  if (buffer.length >= 2) {
    const first = buffer[0];
    const last = buffer[buffer.length - 1];
    const span = last.at - first.at;
    if (span >= 5000) rate = Math.round(((last.count - first.count) / span) * 60_000);
  }

  return (
    <div className="aster_island mb-4 px-4 py-3">
      <div className="flex items-end justify-between mb-1.5 gap-3">
        <span className="flex items-center gap-1.5 text-xs font-medium text-txt-primary truncate min-w-0">
          <svg className="w-3.5 h-3.5 text-brand animate-spin flex-shrink-0" fill="none" viewBox="0 0 24 24">
            <circle className="opacity-25" cx="12" cy="12" r="10" stroke="currentColor" strokeWidth="3" />
            <path className="opacity-90" fill="currentColor" d="M12 2a10 10 0 0 1 10 10h-3a7 7 0 0 0-7-7V2z" />
          </svg>
          <span className="truncate">{t("import_in_progress")}</span>
        </span>
        <span className="text-xs font-normal text-txt-muted tabular-nums flex-shrink-0 leading-none">
          {t("import_messages_count", { count: total })}
        </span>
      </div>
      <div className="h-1.5 rounded-full overflow-hidden bg-[var(--aster-field-bg)]">
        <div className="h-full w-full rounded-full bg-brand animate-pulse" />
      </div>
      <p className="text-[11px] text-txt-muted mt-1.5 tabular-nums">
        {rate > 0 ? `${t("import_pace", { rate: rate.toLocaleString() })} · ` : ""}
        {t("import_elapsed", { elapsed: format_elapsed(now - progress.started_at_ms) })}
        {progress.duplicates > 0 ? ` · ${t("import_duplicates_skipped", { count: progress.duplicates })}` : ""}
      </p>
      <p className="text-[11px] text-txt-muted mt-1">{t("import_no_total_hint")}</p>
    </div>
  );
}

type SetupState =
  | "idle"
  | "requesting_code"
  | "showing_code"
  | "update_required"
  | "expired"
  | "denied"
  | "error";

const UPGRADE_URL = "https://app.astermail.org/settings/billing";


type View = "loading" | "setup" | "guard_pending" | "reconnecting" | "dashboard";
type SignInEnding = "denied" | "expired";
type Tab = "status" | "passwords" | "settings";
type ToastType = "success" | "error" | "info" | "warning";

const LINK_DEVICE_URL = "https://app.astermail.org/link-device";


const SANDBOX_OFF_BY_SETTING = new Set(["forced_off", "disabled_by_environment"]);

function SandboxBanner() {
  const { t } = useTranslation();
  const [status, set_status] = useState<api.WebkitSandboxStatus | null>(null);

  useEffect(() => {
    let active = true;
    api.webkit_sandbox_status().then((next) => { if (active) set_status(next); }).catch(() => {});
    return () => { active = false; };
  }, []);

  if (!status || status.enabled) return null;

  return (
    <div role="status" className="aster_island aster_island_tone_warning flex items-center gap-2 px-3 py-1.5 mb-1.5 text-[12px] font-medium text-txt-primary">
      <svg className="w-3.5 h-3.5 flex-shrink-0" style={{ color: "var(--color-warning)" }} fill="none" stroke="currentColor" strokeWidth={2} viewBox="0 0 24 24">
        <path d="M12 9v3.75m-9.303 3.376c-.866 1.5.217 3.374 1.948 3.374h14.71c1.73 0 2.813-1.874 1.948-3.374L13.949 3.378c-.866-1.5-3.032-1.5-3.898 0L2.697 16.126ZM12 15.75h.007v.008H12v-.008Z" strokeLinecap="round" strokeLinejoin="round" />
      </svg>
      {t(SANDBOX_OFF_BY_SETTING.has(status.reason) ? "sandbox_off_by_setting_banner" : "sandbox_off_banner")}
    </div>
  );
}

const PROVISION_ARM_DELAY_MS = 1_000;
const PROVISION_RESULT_TTL_MS = 120_000;

// Write to the clipboard via the native pasteboard (Tauri plugin), falling back
// to the web clipboard API. The plugin path does not depend on webview
// transient user-activation, so it works even after an intervening await (the
// web API rejects with NotAllowedError in that case).
async function copy_text(value: string): Promise<void> {
  try {
    await clipboard_write_text(value);
  } catch {
    await navigator.clipboard.writeText(value);
  }
}

async function read_clipboard_text(): Promise<string> {
  try {
    return await clipboard_read_text();
  } catch {
    return await navigator.clipboard.readText();
  }
}

// Wipe a copied secret from the clipboard after 30s, but only if the user has
// not since copied something else (avoids clobbering an unrelated later copy).
function clear_clipboard_if_unchanged(value: string): void {
  window.setTimeout(() => {
    read_clipboard_text()
      .then((current) => {
        if (current === value) {
          copy_text("").catch(() => {});
        }
      })
      .catch(() => {});
  }, 30_000);
}


function format_date(iso: string): string {
  return new Date(iso).toLocaleDateString(undefined, {
    year: "numeric",
    month: "short",
    day: "numeric",
  });
}

function format_time(seconds: number): string {
  const m = Math.floor(seconds / 60);
  const s = seconds % 60;
  return `${m}:${s.toString().padStart(2, "0")}`;
}

function format_relative_time(unix_ts: number): string {
  const t = i18next.t.bind(i18next);
  const now = Math.floor(Date.now() / 1000);
  const diff = now - unix_ts;
  if (diff < 0) return t("time_just_now");
  if (diff < 60) return t("time_seconds_ago", { n: diff });
  if (diff < 3600) return t("time_minutes_ago", { n: Math.floor(diff / 60) });
  if (diff < 86400) return t("time_hours_ago", { n: Math.floor(diff / 3600) });
  if (diff < 2592000) return t("time_days_ago", { n: Math.floor(diff / 86400) });
  return new Date(unix_ts * 1000).toLocaleDateString();
}

// Holds the last non-null value so modal content stays rendered through the
// close animation instead of clearing the instant the trigger state goes null.
function use_frozen<T>(value: T | null): T | null {
  const ref = useRef<T | null>(value);
  if (value != null) ref.current = value;
  return value != null ? value : ref.current;
}

function use_theme() {
  const sync_theme = useCallback(async () => {
    const generation = current_sync_generation();
    try {
      const raw = await api.get_user_preferences();
      if (generation !== current_sync_generation()) return;
      const resolved = normalize_preferences(raw);
      if (resolved) {
        apply_preferences(resolved);
        write_cached_preferences(resolved);
      } else {
        clear_cached_preferences();
        apply_preferences(default_resolved_preferences());
      }
    } catch {
      /* keep whatever preferences are currently applied */
    }
  }, []);

  useEffect(() => {
    apply_preferences(read_cached_preferences() ?? default_resolved_preferences());
    sync_theme();

    const on_focus = () => { sync_theme(); };
    window.addEventListener("focus", on_focus);

    const mq = window.matchMedia("(prefers-color-scheme: dark)");
    const on_os_change = () => {
      const current = read_cached_preferences() ?? default_resolved_preferences();
      if (current.theme === "system") apply_preferences(current);
    };
    mq.addEventListener("change", on_os_change);

    const interval = setInterval(() => { sync_theme(); }, 60000);

    return () => {
      window.removeEventListener("focus", on_focus);
      mq.removeEventListener("change", on_os_change);
      clearInterval(interval);
    };
  }, [sync_theme]);

  return sync_theme;
}

interface ToastState {
  id: string;
  message: string;
  type: ToastType;
}

const MAX_TOASTS = 3;

let toast_listeners: ((toasts: ToastState[]) => void)[] = [];
let toast_stack: ToastState[] = [];
const toast_timeouts: Map<string, ReturnType<typeof setTimeout>> = new Map();

function dismiss_toast(id: string) {
  const existing = toast_timeouts.get(id);
  if (existing) { clearTimeout(existing); toast_timeouts.delete(id); }
  toast_stack = toast_stack.filter((t) => t.id !== id);
  toast_listeners.forEach((l) => l([...toast_stack]));
}

function schedule_toast_dismissal(id: string, duration: number) {
  const timeout = setTimeout(() => {
    toast_timeouts.delete(id);
    toast_stack = toast_stack.filter((t) => t.id !== id);
    toast_listeners.forEach((l) => l([...toast_stack]));
  }, duration);
  toast_timeouts.set(id, timeout);
}

function show_toast(message: string, type: ToastType = "info", duration = 2000) {
  const existing = toast_stack.find((t) => t.message === message && t.type === type);
  if (existing) {
    const prior = toast_timeouts.get(existing.id);
    if (prior) clearTimeout(prior);
    schedule_toast_dismissal(existing.id, duration);
    return;
  }

  const id = Math.random().toString(36).slice(2);
  const new_toast: ToastState = { id, message, type };
  const trimmed = [new_toast, ...toast_stack].slice(0, MAX_TOASTS);
  for (const dropped of toast_stack) {
    if (!trimmed.includes(dropped)) {
      const t = toast_timeouts.get(dropped.id);
      if (t) { clearTimeout(t); toast_timeouts.delete(dropped.id); }
    }
  }
  toast_stack = trimmed;
  toast_listeners.forEach((l) => l([...toast_stack]));
  schedule_toast_dismissal(id, duration);
}

function get_toast_icon(type: ToastType) {
  const c = "w-4 h-4";
  if (type === "success") return <CheckIcon className={c} />;
  if (type === "warning") return <ExclamationTriangleIcon className={c} />;
  if (type === "error") return <ExclamationCircleIcon className={c} />;
  return <InformationCircleIcon className={c} />;
}

function toast_layout(position: string) {
  const is_top = position.startsWith("top");
  const is_center = position === "top" || position === "bottom";
  const is_left = position.endsWith("-left");
  const style: Record<string, string> = {};
  if (is_top) style.top = "calc(env(safe-area-inset-top, 0px) + 12px)";
  else style.bottom = "24px";
  if (is_center) { style.left = "50%"; style.transform = "translateX(-50%)"; }
  else if (is_left) style.left = "16px";
  else style.right = "16px";
  const column = is_top ? "flex-col" : "flex-col-reverse";
  const align = is_center ? "items-center" : is_left ? "items-start" : "items-end";
  return { style, column, align, is_top };
}

function ToastContainer() {
  const [toasts, set_toasts] = useState<ToastState[]>(() => [...toast_stack]);
  const [position, set_position] = useState<string>(() => get_toast_position());
  const reduce_motion =
    (typeof window !== "undefined" && window.matchMedia("(prefers-reduced-motion: reduce)").matches) ||
    (typeof document !== "undefined" && document.documentElement.classList.contains("reduce-motion"));

  useEffect(() => {
    const listener = (new_toasts: ToastState[]) => set_toasts(new_toasts);
    toast_listeners.push(listener);
    const off_position = on_toast_position_change(() => set_position(get_toast_position()));
    return () => {
      toast_listeners = toast_listeners.filter((l) => l !== listener);
      off_position();
    };
  }, []);

  const { style, column, align, is_top } = toast_layout(position);
  const y_offset = is_top ? -20 : 20;

  return (
    <div
      aria-atomic="false"
      aria-live="polite"
      role="status"
      className={`fixed z-[100] flex ${column} ${align} gap-2 pointer-events-none`}
      style={style}
    >
      <AnimatePresence>
        {toasts.map((toast) => (
          <motion.div
            key={toast.id}
            className="pointer-events-auto"
            animate={{ opacity: 1, y: 0, scale: 1 }}
            exit={{ opacity: 0, scale: 0.95 }}
            initial={reduce_motion ? false : { opacity: 0, y: y_offset, scale: 0.95 }}
            layout={reduce_motion ? false : "position"}
            transition={{ duration: reduce_motion ? 0 : 0.15, layout: { duration: 0.2 } }}
          >
            <div className="aster_floating px-4 py-2.5 flex items-center gap-2">
              <span className="flex-shrink-0 text-txt-primary">
                {get_toast_icon(toast.type)}
              </span>
              <span className="text-[13px] font-medium text-txt-primary whitespace-nowrap">
                {toast.message}
              </span>
              <button
                aria-label={i18next.t("dismiss")}
                className="press_scale flex-shrink-0 rounded-full text-txt-muted hover:text-txt-primary transition-colors p-1.5 -m-1.5"
                onClick={() => dismiss_toast(toast.id)}
              >
                <XMarkIcon className="w-3.5 h-3.5" />
              </button>
            </div>
          </motion.div>
        ))}
      </AnimatePresence>
    </div>
  );
}

const UPDATE_CHECK_INTERVAL_MS = 6 * 60 * 60 * 1000;

function UpdateBanner() {
  const [info, set_info] = useState<UpdateInfo | null>(null);
  const [dismissed, set_dismissed] = useState(false);
  const { state: install_state, start: start_install } = use_update_installer();
  const reduce_motion = useReducedMotion();

  useEffect(() => {
    if (!updates_supported()) return;
    let cancelled = false;
    const run = async () => {
      try {
        const result = await check_for_update();
        if (cancelled || !result) return;
        if (get_last_notified_version() !== result.version) {
          set_info(result);
          notify_native(i18next.t("notif_update_title"), i18next.t("update_card_available", { version: result.version }));
        }
      } catch {
        return;
      }
    };
    run();
    const id = window.setInterval(run, UPDATE_CHECK_INTERVAL_MS);
    return () => {
      cancelled = true;
      window.clearInterval(id);
    };
  }, []);

  const handle_dismiss = () => {
    if (!info) return;
    mark_version_notified(info.version);
    set_dismissed(true);
  };

  return (
    <div className="pointer-events-none fixed bottom-4 end-4 z-[9999]">
      <AnimatePresence>
        {info && !dismissed && (
          <motion.div
            key={info.version}
            animate={{ opacity: 1, y: 0, scale: 1 }}
            className="pointer-events-auto"
            exit={reduce_motion ? { opacity: 0 } : { opacity: 0, y: 12, scale: 0.97 }}
            initial={reduce_motion ? { opacity: 0 } : { opacity: 0, y: 24, scale: 0.96 }}
            transition={reduce_motion ? { duration: 0.15 } : { type: "spring", stiffness: 380, damping: 32, mass: 0.9 }}
          >
            <UpdateCard
              install={install_state}
              notes={info.notes}
              version={info.version}
              on_dismiss={handle_dismiss}
              on_install={start_install}
            />
          </motion.div>
        )}
      </AnimatePresence>
    </div>
  );
}

function Spinner({ class_name = "" }: { class_name?: string }) {
  return (
    <svg
      className={`animate-spin ${class_name}`}
      fill="none"
      viewBox="0 0 24 24"
    >
      <circle
        className="opacity-25"
        cx="12"
        cy="12"
        r="10"
        stroke="currentColor"
        strokeWidth="4"
      />
      <path
        className="opacity-75"
        d="M4 12a8 8 0 018-8V0C5.373 0 0 5.373 0 12h4z"
        fill="currentColor"
      />
    </svg>
  );
}

function CopyIcon() {
  return (
    <svg className="w-3.5 h-3.5" fill="none" stroke="currentColor" strokeWidth={2} viewBox="0 0 24 24">
      <rect height="13" rx="2" width="13" x="9" y="9" />
      <path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1" strokeLinecap="round" strokeLinejoin="round" />
    </svg>
  );
}

async function copy_secret(value: string): Promise<void> {
  await copy_text(value);
  clear_clipboard_if_unchanged(value);
}

function CopyValue({ value, mono = true, secret = false }: { value: string; mono?: boolean; secret?: boolean }) {
  const { t } = useTranslation();
  const on_copy = async () => {
    try {
      await (secret ? copy_secret(value) : copy_text(value));
      show_toast(t("copied_to_clipboard"), "success");
    } catch {
      show_toast(t("failed_to_copy"), "error");
    }
  };
  return (
    <button
      type="button"
      onClick={on_copy}
      title={t("copy_to_clipboard")}
      aria-label={t("copy_to_clipboard")}
      className="press_layer group ms-auto inline-flex items-center justify-end gap-1.5 max-w-full min-w-0 h-8 rounded-[var(--aster-radius-item)] px-2 cursor-pointer transition-colors hover:bg-[var(--aster-field-bg)] focus:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-edge-primary"
    >
      <span title={value} className={`truncate text-txt-primary ${mono ? "font-mono" : ""}`}>{value}</span>
      <span className="flex-shrink-0 text-txt-muted group-hover:text-txt-primary">
        <CopyIcon />
      </span>
    </button>
  );
}

function CopyIconButton({ value }: { value: string }) {
  const { t } = useTranslation();
  const on_copy = async () => {
    try {
      await copy_text(value);
      show_toast(t("copied_to_clipboard"), "success");
    } catch {
      show_toast(t("failed_to_copy"), "error");
    }
  };
  return (
    <button
      type="button"
      onClick={on_copy}
      title={t("copy_to_clipboard")}
      aria-label={t("copy_to_clipboard")}
      className="press_scale inline-flex items-center justify-center w-8 h-8 rounded-full text-txt-muted transition-colors hover:bg-[var(--aster-field-hover)] hover:text-txt-primary focus:outline-none focus-visible:ring-2 focus-visible:ring-edge-primary"
    >
      <CopyIcon />
    </button>
  );
}

function SettingsGroup({ title, description, hint, trailing, tone, search_group, children }: { title?: string; icon?: ReactNode; description?: ReactNode; hint?: ReactNode; trailing?: ReactNode; tone?: "default" | "danger" | "accent" | "warning" | "success"; search_group?: SettingsSearchGroup; children: ReactNode }) {
  return (
    <IslandSection className="mb-6" data-search-group={search_group} description={description} divided footer={hint} title={title} tone={tone} trailing={trailing}>
      {children}
    </IslandSection>
  );
}

function IslandBlockRow({ children, className = "" }: { children: ReactNode; className?: string }) {
  return (
    <div className={`aster_island_row aster_island_row_block px-[var(--aster-island-row-pad-x)] py-[var(--aster-island-row-pad-y)] ${className}`}>
      {children}
    </div>
  );
}

function ServerCard({ title, hint, search_group, children }: { icon?: ReactNode; title: string; hint?: ReactNode; search_group?: SettingsSearchGroup; children: ReactNode }) {
  return (
    <IslandSection className="mb-6" data-search-group={search_group} divided footer={hint} title={title}>
      {children}
    </IslandSection>
  );
}

function SettingRow({ icon, label, sublabel, danger, search_id, children }: { icon?: ReactNode; label: ReactNode; sublabel?: ReactNode; danger?: boolean; search_id?: string; children?: ReactNode }) {
  return <IslandRow data-search-id={search_id} description={sublabel} destructive={danger} icon={icon} label={label} trailing={children} />;
}

function ActionRow({ icon, label, sublabel, on_click, disabled, right, danger, search_id }: { icon?: ReactNode; label: ReactNode; sublabel?: ReactNode; on_click: () => void; disabled?: boolean; right?: ReactNode; danger?: boolean; search_id?: string }) {
  return <IslandRow chevron={right === undefined} data-search-id={search_id} description={sublabel} destructive={danger} disabled={disabled} icon={icon} label={label} on_press={on_click} trailing={right} />;
}

function Toggle({ checked, disabled, on_click }: { checked: boolean; disabled?: boolean; on_click: () => void }) {
  return <Switch checked={checked} disabled={disabled} onCheckedChange={() => on_click()} />;
}

function InfoRow({ label, value, copy = true, mono = true, secret = false, search_id }: { label: string; value: string; copy?: boolean; mono?: boolean; secret?: boolean; search_id?: string }) {
  return (
    <IslandRow
      data-search-id={search_id}
      className="[&_.aster_island_row_text]:flex-none [&_.aster_island_row_trailing]:min-w-0 [&_.aster_island_row_trailing]:flex-1 [&_.aster_island_row_trailing]:justify-end"
      label={label}
      trailing={copy
        ? <CopyValue value={value} mono={mono} secret={secret} />
        : <span className={`text-[14px] text-end text-txt-secondary truncate ${mono ? "font-mono" : ""}`} title={value}>{value}</span>}
    />
  );
}

function ProvisionSettingsRows({ settings }: { settings: ProvisionBundle }) {
  const { t } = useTranslation();
  return (
    <div className="mt-3">
      <InfoRow label={t("field_username")} value={settings.email} />
      <InfoRow label={t("field_password")} value={settings.app_password} secret />
      <InfoRow label={t("field_hostname")} value={settings.imap_host} />
      <InfoRow label={t("imap_port")} value={String(settings.imap_port)} />
      <InfoRow label={t("smtp_port")} value={String(settings.smtp_port)} />
      {settings.jmap_enabled && <InfoRow label={t("field_session_url")} value={settings.jmap_url} />}
      {settings.carddav_enabled && <InfoRow label={t("field_carddav_url")} value={settings.carddav_url} />}
      {settings.carddav_enabled && <InfoRow label={t("field_caldav_url")} value={settings.caldav_url} />}
    </div>
  );
}

function SetupStep({ n, title, children }: { n: number; title: string; children: ReactNode }) {
  return (
    <div className="flex gap-3">
      <div className="flex-shrink-0 w-4 text-txt-muted text-sm font-semibold tabular-nums mt-px">{n}</div>
      <div className="flex-1 min-w-0 space-y-2">
        <p className="text-sm font-semibold text-txt-primary">{title}</p>
        {children}
      </div>
    </div>
  );
}

function SetupNote({ children }: { children: ReactNode }) {
  return <p className="text-txt-tertiary text-[13px] leading-relaxed">{children}</p>;
}

function SetupBox({ children }: { children: ReactNode }) {
  return <div className="space-y-0.5">{children}</div>;
}

function SetupGroupLabel({ children }: { children: ReactNode }) {
  return <p className="text-[13px] font-medium text-txt-secondary pt-1">{children}</p>;
}

function SetupRow({ label, value, hint, mono = true }: { label: string; value?: string; hint?: string; mono?: boolean }) {
  return (
    <div className="flex items-center justify-between gap-3 text-sm min-h-[30px]">
      <span className="text-txt-muted flex-shrink-0">{label}</span>
      {value
        ? <CopyValue value={value} mono={mono} />
        : <span className="text-txt-tertiary text-xs italic text-right">{hint}</span>}
    </div>
  );
}

function UserAvatar({
  email,
  profile_picture,
  profile_color,
  display_name,
  size = 32,
}: {
  email: string;
  profile_picture: string | null;
  profile_color: string | null;
  display_name: string | null;
  size?: number;
}) {
  const [img_error, set_img_error] = useState(false);

  if (profile_picture && !img_error) {
    return (
      <div
        className="rounded-full flex-shrink-0 overflow-hidden"
        style={{ width: size, height: size, minWidth: size, minHeight: size }}
      >
        <img
          alt={display_name || email}
          className="w-full h-full object-cover"
          crossOrigin="anonymous"
          decoding="async"
          draggable={false}
          referrerPolicy="no-referrer"
          src={profile_picture}
          onError={() => set_img_error(true)}
        />
      </div>
    );
  }

  const bg = profile_color && HEX_COLOR.test(profile_color) ? profile_color : get_avatar_color(email, display_name);
  const initials = get_initials(display_name, email);
  const font_size = Math.round(size * (initials.length > 1 ? 0.36 : 0.44));

  return (
    <div
      aria-label={display_name || email || undefined}
      className="rounded-full flex-shrink-0 flex items-center justify-center select-none font-semibold"
      role="img"
      style={{ width: size, height: size, minWidth: size, minHeight: size, backgroundColor: bg, color: get_contrast_text(bg), fontSize: font_size, letterSpacing: initials.length > 1 ? "-0.02em" : undefined }}
    >
      {initials}
    </div>
  );
}

const DEFAULT_CODE_LIFETIME = 600;

function SetupView({
  on_enrolled,
  on_activation_pending,
  can_go_back,
  on_back,
  initial_state,
}: {
  on_enrolled: () => void;
  on_activation_pending: () => void;
  can_go_back: boolean;
  on_back: () => void;
  initial_state?: SignInEnding;
}) {
  const { t } = useTranslation();
  const [state, set_state] = useState<SetupState>(initial_state ?? "idle");
  const [code, set_code] = useState<string | null>(null);
  const [device_fingerprint, set_device_fingerprint] = useState("");
  const [time_left, set_time_left] = useState(0);

  const poll_ref = useRef<ReturnType<typeof setTimeout> | null>(null);
  const countdown_ref = useRef<ReturnType<typeof setInterval> | null>(null);
  const poll_count_ref = useRef(0);
  const active_ref = useRef(true);

  const stop_polling = useCallback(() => {
    if (poll_ref.current) { clearTimeout(poll_ref.current); poll_ref.current = null; }
    if (countdown_ref.current) { clearInterval(countdown_ref.current); countdown_ref.current = null; }
    poll_count_ref.current = 0;
  }, []);

  useEffect(() => {
    return () => { active_ref.current = false; stop_polling(); };
  }, [stop_polling]);

  const start_code_flow = useCallback(async () => {
    set_state("requesting_code");
    stop_polling();
    active_ref.current = true;

    try {
      const result = await api.get_setup_code();
      set_code(result.code);
      set_device_fingerprint(result.device_fingerprint ?? "");
      const lifetime =
        result.expires_in > 0 ? result.expires_in : DEFAULT_CODE_LIFETIME;
      const expiry = Date.now() + lifetime * 1000;
      set_time_left(lifetime);
      set_state("showing_code");

      countdown_ref.current = setInterval(() => {
        const remaining = Math.max(0, Math.round((expiry - Date.now()) / 1000));
        set_time_left(remaining);
        if (remaining <= 0) { stop_polling(); set_state("expired"); }
      }, 1000);

      const get_poll_delay = (count: number): number => {
        if (count < 10) return 3000;
        if (count < 20) return 5000;
        return 8000;
      };

      const schedule_poll = () => {
        poll_count_ref.current += 1;
        if (Date.now() >= expiry) { stop_polling(); set_state("expired"); return; }
        poll_ref.current = setTimeout(async () => {
          if (!active_ref.current) return;
          try {
            const status = await api.check_setup_confirmation();
            if (status === "confirmed") { stop_polling(); on_enrolled(); return; }
            if (status === "activation_pending") { stop_polling(); set_code(null); on_activation_pending(); return; }
            if (status === "denied") { stop_polling(); set_code(null); set_state("denied"); return; }
            if (status === "expired") { stop_polling(); set_state("expired"); return; }
          } catch (error) {
            if (api.requires_bridge_update(error)) {
              stop_polling();
              set_code(null);
              set_state("update_required");
              return;
            }
            if (api.sign_in_not_kept(error)) {
              stop_polling();
              set_code(null);
              set_state("error");
              return;
            }
            /* keep polling on transient errors */
          }
          schedule_poll();
        }, get_poll_delay(poll_count_ref.current));
      };

      schedule_poll();
    } catch (error) {
      set_state(api.requires_bridge_update(error) ? "update_required" : "error");
    }
  }, [stop_polling, on_enrolled, on_activation_pending]);

  const handle_copy_code = async () => {
    if (!code) return;
    try {
      await copy_text(code.replace(/-/g, ""));
      show_toast(t("copied_to_clipboard"), "success");
    } catch {
      show_toast(t("failed_to_copy"), "error");
    }
  };

  const handle_copy_link = async () => {
    try {
      await navigator.clipboard.writeText(LINK_DEVICE_URL);
      show_toast(t("copied_to_clipboard"), "success");
    } catch {
      show_toast(t("failed_to_copy"), "error");
    }
  };

  const handle_back = () => { stop_polling(); set_state("idle"); set_code(null); on_back(); };
  const code_chars = code ? code.replace(/-/g, "").split("") : [];

  return (
    <div className="fixed inset-0 overflow-y-auto" style={{ backgroundColor: "var(--bg-secondary)" }}>
      <div className="min-h-full flex items-center justify-center px-4 py-8">
        <div className="flex flex-col items-center w-full max-w-sm px-4">
          <div className="flex justify-center">
            <BridgeWordmark size="lg" />
          </div>

          {state === "idle" && (
            <>
              <h1 className="text-xl font-semibold mt-6 text-txt-primary text-center">{t("setup_title")}</h1>
              <p className="text-sm mt-2 leading-relaxed text-txt-tertiary text-center">
                {t("setup_subtitle")}
              </p>
              <Button className="w-full mt-6" size="xl" variant="depth" onClick={start_code_flow}>{t("setup_get_started")}</Button>
              {can_go_back && (
                <button className="mt-3 text-sm text-txt-muted hover:text-txt-tertiary active:opacity-70 transition-colors" onClick={handle_back}>
                  {t("setup_back_to_dashboard")}
                </button>
              )}
            </>
          )}

          {state === "requesting_code" && <div className="mt-8"><Spinner class_name="w-6 h-6 text-txt-muted" /></div>}

          {state === "showing_code" && (
            <>
              <h1 className="text-xl font-semibold mt-6 text-txt-primary text-center">{t("setup_title")}</h1>
              <p className="text-sm mt-2 leading-relaxed text-txt-tertiary text-center">
                {t("setup_code_subtitle")}
              </p>
              <div className="w-full mt-6">
                <div className="flex items-center justify-between mb-3">
                  <span className="text-xs font-medium text-txt-muted">{t("setup_expires_in", { time: format_time(time_left) })}</span>
                  <button type="button" aria-label={t("setup_copy_code")} className="press_scale p-1.5 rounded-[var(--aster-radius-item)] transition-colors hover:bg-[var(--aster-field-hover)] text-txt-muted focus:outline-none focus-visible:ring-2 focus-visible:ring-edge-primary" onClick={handle_copy_code}>
                    <CopyIcon />
                  </button>
                </div>
                <div data-ripple className="grid grid-cols-8 gap-2 cursor-pointer" onClick={handle_copy_code}>
                  {code_chars.map((char, i) => (
                    <div key={i} className="relative overflow-hidden rounded-[var(--aster-radius-item)] py-2.5 text-center transition-colors bg-[var(--aster-field-bg)] hover:bg-[var(--aster-field-hover)]">
                      <span className="text-base font-mono font-bold text-txt-primary">{char}</span>
                    </div>
                  ))}
                </div>
              </div>
              {device_fingerprint && (
                <div className="w-full mt-4 text-center">
                  <span className="text-xs font-medium text-txt-muted">{t("setup_device_fingerprint")}</span>
                  <p className="mt-1 text-sm font-mono font-semibold text-txt-primary select-text">{device_fingerprint}</p>
                  <p className="mt-1 text-xs leading-relaxed text-txt-muted">{t("setup_device_fingerprint_hint")}</p>
                </div>
              )}
              <div className="flex items-center gap-3 w-full mt-6">
                <Button className="flex-1" size="xl" variant="secondary" onClick={handle_copy_code}>{t("setup_copy_code")}</Button>
                <Button className="flex-1" size="xl" variant="depth" onClick={() => api.open_url(LINK_DEVICE_URL)}>{t("setup_open_browser")}</Button>
              </div>
              <button type="button" className="mt-4 flex items-center gap-1.5 rounded-[var(--aster-radius-item)] text-xs text-txt-muted hover:text-txt-tertiary active:opacity-70 transition-colors focus:outline-none focus-visible:ring-2 focus-visible:ring-edge-primary" onClick={handle_copy_link}>
                <span className="underline underline-offset-2">{LINK_DEVICE_URL}</span>
                <CopyIcon />
              </button>
              <div className="mt-6 flex items-center gap-2">
                <Spinner class_name="w-4 h-4 text-txt-muted" />
                <span className="text-xs text-txt-muted">{t("setup_listening")}</span>
              </div>
              {can_go_back && (
                <button className="mt-4 text-sm text-txt-muted hover:text-txt-tertiary active:opacity-70 transition-colors" onClick={handle_back}>{t("cancel")}</button>
              )}
            </>
          )}

          {state === "expired" && (
            <>
              <h1 className="text-xl font-semibold mt-6 text-txt-primary text-center">{t("setup_expired_title")}</h1>
              <p className="text-sm mt-2 leading-relaxed text-txt-tertiary text-center">{t("setup_expired_subtitle")}</p>
              <Button className="w-full mt-6" size="xl" variant="depth" onClick={start_code_flow}>{t("setup_get_new_code")}</Button>
              {can_go_back && <button className="mt-3 text-sm text-txt-muted hover:text-txt-tertiary active:opacity-70 transition-colors" onClick={handle_back}>{t("setup_back_to_dashboard")}</button>}
            </>
          )}

          {state === "denied" && (
            <>
              <h1 className="text-xl font-semibold mt-6 text-txt-primary text-center">{t("guard_denied_title")}</h1>
              <p role="status" className="text-sm mt-2 leading-relaxed text-txt-tertiary text-center">{t("guard_denied")}</p>
              <Button className="w-full mt-6" size="xl" variant="depth" onClick={start_code_flow}>{t("setup_get_new_code")}</Button>
              {can_go_back && <button className="mt-3 text-sm text-txt-muted hover:text-txt-tertiary active:opacity-70 transition-colors" onClick={handle_back}>{t("setup_back_to_dashboard")}</button>}
            </>
          )}

          {(state === "error" || state === "update_required") && (
            <>
              <h1 className="text-xl font-semibold mt-6 text-txt-primary text-center">
                {state === "update_required" ? t("notif_update_title") : t("setup_error_title")}
              </h1>
              <p role="alert" className="text-sm mt-2 leading-relaxed text-txt-tertiary text-center">
                {state === "update_required" ? t("toast_bridge_update_required") : t("setup_error_subtitle")}
              </p>
              <Button className="w-full mt-6" size="xl" variant="depth" onClick={start_code_flow}>{t("setup_try_again")}</Button>
              {can_go_back && <button className="mt-3 text-sm text-txt-muted hover:text-txt-tertiary active:opacity-70 transition-colors" onClick={handle_back}>{t("setup_back_to_dashboard")}</button>}
            </>
          )}
        </div>
      </div>
    </div>
  );
}

function SidebarNavButton({
  label,
  icon,
  active,
  on_click,
  badge,
}: {
  label: string;
  icon: React.ReactNode;
  active: boolean;
  on_click: () => void;
  badge?: number;
}) {
  return (
    <button
      className={`sidebar-nav-btn relative w-full flex items-center gap-2.5 rounded-[12px] px-2.5 h-8 text-[14px] ${
        active ? "sidebar-active" : ""
      }`}
      style={{
        zIndex: 1,
        color: active ? "var(--text-primary)" : "var(--text-secondary)",
      }}
      onClick={on_click}
      onPointerDown={(event) => {
        if (event.button === 0 && !active) on_click();
      }}
    >
      <span
        className="w-4 h-4 flex-shrink-0 flex items-center justify-center"
        style={{ color: active ? "var(--text-primary)" : "var(--text-secondary)" }}
      >
        {icon}
      </span>
      <span className="flex-1 text-start">{label}</span>
      {badge != null && badge > 0 && (
        <span className="text-[13px] text-txt-muted tabular-nums">
          {badge}
        </span>
      )}
    </button>
  );
}

function AccountMenuInfoIcon() {
  return (
    <svg aria-hidden="true" fill="currentColor" viewBox="0 0 24 24">
      <path
        clipRule="evenodd"
        d="M12 2.25a9.75 9.75 0 1 0 0 19.5 9.75 9.75 0 0 0 0-19.5Zm0 4a1.35 1.35 0 1 0 0 2.7 1.35 1.35 0 0 0 0-2.7Zm0 4a1.1 1.1 0 0 0-1.1 1.1v5.3a1.1 1.1 0 1 0 2.2 0v-5.3a1.1 1.1 0 0 0-1.1-1.1Z"
        fillRule="evenodd"
      />
    </svg>
  );
}

function AccountMenu({
  email,
  display_address,
  display_name,
  profile_picture,
  profile_color,
  plan_code,
  on_sign_out,
}: {
  email: string | null;
  display_address: ResolvedDisplayAddress | null;
  display_name: string | null;
  profile_picture: string | null;
  profile_color: string | null;
  plan_code: string | null;
  on_sign_out: () => void;
}) {
  const { t } = useTranslation();
  const [show_menu, set_show_menu] = useState(false);
  const [show_sign_out_modal, set_show_sign_out_modal] = useState(false);
  const [greeting, set_greeting] = useState("");
  const [app_version, set_app_version] = useState("");
  const menu_ref = useRef<HTMLDivElement>(null);
  const pointer_close_ref = useRef(false);
  const shown_address = display_address?.address ?? email;
  const signs_in_as = display_address?.signs_in_as ?? null;
  const account_name = account_menu_name(display_name, shown_address);
  const plan_tier = plan_badge_tier(plan_code);
  const plan_label_key = account_menu_plan_label_key(plan_tier);
  const plan_label = plan_label_key ? t(plan_label_key) : "";

  const open_account_settings = () => {
    set_show_menu(false);
    api.open_url(ACCOUNT_SETTINGS_URL);
  };

  const open_menu_link = (url: string) => {
    set_show_menu(false);
    api.open_url(url);
  };

  useEffect(() => {
    if (!show_menu) return;
    const key = account_menu_greeting_key(new Date().getHours());
    set_greeting(t("greeting_with_comma", { greeting: t(key) }));
  }, [show_menu, t]);

  useEffect(() => {
    if (!show_menu || app_version) return;
    import("@tauri-apps/api/app").then(({ getVersion }) => getVersion()).then(set_app_version).catch(() => {});
  }, [show_menu, app_version]);

  const copy_email = (value: string | null) => {
    if (!value) return;
    copy_text(value).then(
      () => show_toast(t("address_copied"), "success"),
      () => show_toast(t("copy_failed"), "error"),
    );
  };

  return (
    <>
      <Popover open={show_menu} onOpenChange={set_show_menu}>
        <PopoverTrigger asChild>
          <button
            aria-label={t("account_menu")}
            className="account_avatar_button flex flex-shrink-0 items-center justify-center w-9 h-9 rounded-full p-0 leading-none outline-none focus:outline-none focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[var(--accent-color)]"
            type="button"
          >
            <span className={`account_avatar_ring inline-flex leading-none ${plan_tier ? "plan_ring" : ""}`}>
              <UserAvatar
                email={email || ""}
                profile_picture={profile_picture}
                profile_color={profile_color}
                display_name={display_name}
                size={32}
              />
            </span>
          </button>
        </PopoverTrigger>
        <PopoverContent
          ref={menu_ref}
          align="end"
          className="account_menu_surface w-[352px] max-w-[calc(100vw-24px)] p-2 rounded-[var(--aster-island-radius)] data-[state=closed]:animate-none data-[state=closed]:zoom-out-100 data-[state=closed]:slide-in-from-top-0"
          sideOffset={8}
          style={{ boxShadow: "0 18px 40px -12px rgba(0, 0, 0, 0.5), 0 4px 12px -4px rgba(0, 0, 0, 0.3)" }}
          onCloseAutoFocus={(e) => {
            if (pointer_close_ref.current) e.preventDefault();
            pointer_close_ref.current = false;
          }}
          onOpenAutoFocus={(e) => {
            e.preventDefault();
            pointer_close_ref.current = false;
            menu_ref.current?.focus();
          }}
          onPointerDownOutside={() => { pointer_close_ref.current = true; }}
        >
          <div className="account_menu_logo">
            <BridgeWordmark />
          </div>
          <div className="account_menu_card rounded-[18px] px-4 py-4">
            <div className="flex items-center gap-3.5">
              <span className={plan_tier ? "plan_ring" : "inline-flex leading-none flex-shrink-0"}>
                <UserAvatar
                  email={email || ""}
                  profile_picture={profile_picture}
                  profile_color={profile_color}
                  display_name={display_name}
                  size={48}
                />
              </span>
              <div className="flex flex-col min-w-0 flex-1 gap-0.5">
                <span className="text-[12px] leading-tight" style={{ color: "var(--text-muted)" }}>
                  {greeting}
                </span>
                <span className="flex items-center gap-1.5 min-w-0">
                  <span
                    className="min-w-0 flex-1 text-[15px] font-semibold leading-tight truncate"
                    style={{ color: "var(--text-primary)" }}
                    title={account_name}
                  >
                    {account_name}
                  </span>
                  <PlanBadgeView
                    aria_label={t("account_menu_plan_aria", { plan: plan_label })}
                    label={plan_label}
                    tier={plan_tier}
                    title={t("account_menu_plan_title", { plan: plan_label })}
                  />
                </span>
                <button
                  aria-label={shown_address ? `${shown_address}, ${t("copy")}` : undefined}
                  className="text-[12px] leading-tight truncate text-start transition-colors hover:text-[var(--text-secondary)]"
                  style={{ color: "var(--text-muted)" }}
                  title={shown_address ?? undefined}
                  type="button"
                  onClick={() => copy_email(shown_address)}
                >
                  {shown_address}
                </button>
                {signs_in_as && (
                  <button
                    aria-label={`${t("signs_in_as", { email: signs_in_as })}, ${t("copy")}`}
                    className="text-[11px] leading-tight truncate text-start transition-colors hover:text-[var(--text-secondary)]"
                    style={{ color: "var(--text-muted)" }}
                    title={t("signs_in_as", { email: signs_in_as })}
                    type="button"
                    onClick={() => copy_email(signs_in_as)}
                  >
                    {t("signs_in_as", { email: signs_in_as })}
                  </button>
                )}
              </div>
            </div>

            <button
              className="account_menu_manage mt-3.5 w-full h-9 rounded-full text-[13px] font-medium transition-colors"
              type="button"
              onClick={open_account_settings}
            >
              {t("account_menu_account_settings")}
            </button>
          </div>

          <div className="mt-2 flex flex-col gap-2">
            <div className="account_menu_group">
              <button
                className="account_menu_tile"
                type="button"
                onClick={() => open_menu_link(HELP_CENTER_URL)}
              >
                <span className="account_menu_tile_icon">
                  <SolidQuestionMarkCircleIcon className="w-[18px] h-[18px]" />
                </span>
                <span className="account_menu_tile_label">{t("help_center")}</span>
              </button>
              <button
                className="account_menu_tile"
                type="button"
                onClick={() => open_menu_link(REPORT_BUG_URL)}
              >
                <span className="account_menu_tile_icon">
                  <SolidExclamationTriangleIcon className="w-[18px] h-[18px]" />
                </span>
                <span className="account_menu_tile_label">{t("report_bug")}</span>
              </button>
            </div>
            <div className="account_menu_group">
              <button
                className="account_menu_tile account_menu_tile_danger"
                type="button"
                onClick={() => { set_show_menu(false); set_show_sign_out_modal(true); }}
              >
                <span className="account_menu_tile_icon">
                  <SolidArrowRightStartOnRectangleIcon className="w-[18px] h-[18px] stroke-current stroke-[0.85]" />
                </span>
                <span className="account_menu_tile_label">{t("sign_out")}</span>
              </button>
            </div>
          </div>
          {app_version && (
            <p className="account_menu_version">
              <AccountMenuInfoIcon />
              <span dir="ltr">{`${t("app_name")} ${app_version}`}</span>
            </p>
          )}
        </PopoverContent>
      </Popover>
      <Modal open={show_sign_out_modal} on_close={() => set_show_sign_out_modal(false)}>
        <p className="text-base font-semibold text-txt-primary">{t("sign_out_title")}</p>
        <ModalBody>{t("sign_out_body")}</ModalBody>
        <ModalActions>
          <Button variant="ghost" size="md" onClick={() => set_show_sign_out_modal(false)}>{t("cancel")}</Button>
          <Button variant="destructive" size="md" onClick={() => { set_show_sign_out_modal(false); on_sign_out(); }}>{t("sign_out")}</Button>
        </ModalActions>
      </Modal>
    </>
  );
}

function TopBar({
  email,
  display_address,
  display_name,
  profile_picture,
  profile_color,
  plan_code,
  on_sign_out,
  search,
}: {
  email: string | null;
  display_address: ResolvedDisplayAddress | null;
  display_name: string | null;
  profile_picture: string | null;
  profile_color: string | null;
  plan_code: string | null;
  on_sign_out: () => void;
  search?: ReactNode;
}) {
  return (
    <header
      className="relative z-40 flex items-center h-14 pe-3 flex-shrink-0 select-none"
      style={{ backgroundColor: "var(--bg-secondary)" }}
    >
      <div className="flex items-center flex-shrink-0 w-64 ps-[22px] pe-2.5">
        <BridgeWordmark />
      </div>
      <div className="flex flex-1 min-w-0 items-center ps-2">
        {search}
      </div>
      <div className="flex items-center flex-shrink-0 ms-auto ps-2">
        <AccountMenu
          email={email}
          display_address={display_address}
          display_name={display_name}
          profile_picture={profile_picture}
          profile_color={profile_color}
          plan_code={plan_code}
          on_sign_out={on_sign_out}
        />
      </div>
    </header>
  );
}

function Sidebar({
  active_tab,
  on_tab_change,
  outbox_count,
}: {
  active_tab: Tab;
  on_tab_change: (tab: Tab) => void;
  outbox_count: number;
}) {
  const { t } = useTranslation();

  return (
    <aside
      className="flex h-full flex-col flex-shrink-0 w-64 min-w-64 max-w-64"
      style={{ backgroundColor: "var(--sidebar-bg)" }}
    >
      <nav className="flex-1 px-2.5 pt-0.5 pb-2 relative">
        <div
          className="sidebar-indicator absolute inset-x-2.5 rounded-[12px] pointer-events-none"
          style={{
            height: 32,
            backgroundColor: "var(--indicator-bg)",
            transform: `translateY(${active_tab === "status" ? 0 : active_tab === "passwords" ? 34 : 68}px)`,
            zIndex: 0,
          }}
        />
        <SidebarNavButton
          label={t("nav_configuration")}
          active={active_tab === "status"}
          on_click={() => on_tab_change("status")}
          icon={
            <svg className="w-4 h-4" fill="none" stroke="currentColor" strokeWidth={1.5} viewBox="0 0 24 24">
              <path d="M9.594 3.94c.09-.542.56-.94 1.11-.94h2.593c.55 0 1.02.398 1.11.94l.213 1.281c.063.374.313.686.645.87.074.04.147.083.22.127.325.196.72.257 1.075.124l1.217-.456a1.125 1.125 0 0 1 1.37.49l1.296 2.247a1.125 1.125 0 0 1-.26 1.431l-1.003.827c-.293.241-.438.613-.43.992a7.723 7.723 0 0 1 0 .255c-.008.378.137.75.43.991l1.004.827c.424.35.534.955.26 1.43l-1.298 2.247a1.125 1.125 0 0 1-1.369.491l-1.217-.456c-.355-.133-.75-.072-1.076.124a6.47 6.47 0 0 1-.22.128c-.331.183-.581.495-.644.869l-.213 1.281c-.09.543-.56.94-1.11.94h-2.594c-.55 0-1.019-.398-1.11-.94l-.213-1.281c-.062-.374-.312-.686-.644-.87a6.52 6.52 0 0 1-.22-.127c-.325-.196-.72-.257-1.076-.124l-1.217.456a1.125 1.125 0 0 1-1.369-.49l-1.297-2.247a1.125 1.125 0 0 1 .26-1.431l1.004-.827c.292-.24.437-.613.43-.991a6.932 6.932 0 0 1 0-.255c.007-.38-.138-.751-.43-.992l-1.004-.827a1.125 1.125 0 0 1-.26-1.43l1.297-2.247a1.125 1.125 0 0 1 1.37-.491l1.216.456c.356.133.751.072 1.076-.124.072-.044.146-.086.22-.128.332-.183.582-.495.644-.869l.214-1.28Z" strokeLinecap="round" strokeLinejoin="round" />
              <path d="M15 12a3 3 0 1 1-6 0 3 3 0 0 1 6 0Z" strokeLinecap="round" strokeLinejoin="round" />
            </svg>
          }
        />
        <SidebarNavButton
          label={t("nav_app_passwords")}
          active={active_tab === "passwords"}
          on_click={() => on_tab_change("passwords")}
          icon={
            <svg className="w-4 h-4" fill="none" stroke="currentColor" strokeWidth={1.5} viewBox="0 0 24 24">
              <path d="M15.75 5.25a3 3 0 0 1 3 3m3 0a6 6 0 0 1-7.029 5.912c-.563-.097-1.159.026-1.563.43L10.5 17.25H8.25v2.25H6v2.25H2.25v-2.818c0-.597.237-1.17.659-1.591l6.499-6.499c.404-.404.527-1 .43-1.563A6 6 0 1 1 21.75 8.25Z" strokeLinecap="round" strokeLinejoin="round" />
            </svg>
          }
        />
        <SidebarNavButton
          label={t("nav_settings")}
          active={active_tab === "settings"}
          on_click={() => on_tab_change("settings")}
          badge={outbox_count}
          icon={
            <svg className="w-4 h-4" fill="none" stroke="currentColor" strokeWidth={1.5} viewBox="0 0 24 24">
              <path d="M10.5 6h9.75M10.5 6a1.5 1.5 0 1 1-3 0m3 0a1.5 1.5 0 1 0-3 0M3.75 6H7.5m3 12h9.75m-9.75 0a1.5 1.5 0 0 1-3 0m3 0a1.5 1.5 0 0 0-3 0m-3.75 0H7.5m9-6h3.75m-3.75 0a1.5 1.5 0 0 1-3 0m3 0a1.5 1.5 0 0 0-3 0m-9.75 0h9.75" strokeLinecap="round" strokeLinejoin="round" />
            </svg>
          }
        />
      </nav>

    </aside>
  );
}

function ConnectedFor({ since }: { since: number }) {
  const { t } = useTranslation();
  const [now, set_now] = useState(() => Date.now());
  useEffect(() => {
    const timer = setInterval(() => set_now(Date.now()), 30_000);
    return () => clearInterval(timer);
  }, []);
  const { hours, minutes } = uptime_parts(since, now);
  if (hours === 0 && minutes === 0) return <>{t("status_card_connected_just_now")}</>;
  const duration = hours > 0 ? t("status_card_duration_hours", { hours, minutes }) : t("status_card_duration_minutes", { minutes });
  return <>{t("status_card_connected_for", { duration })}</>;
}

function ServiceStatus({ listening }: { listening: boolean }) {
  const { t } = useTranslation();
  return (
    <span className={`inline-flex items-center gap-1.5 text-[13px] ${listening ? "text-txt-secondary" : "text-txt-muted"}`}>
      <span
        aria-hidden="true"
        className="inline-block w-1.5 h-1.5 rounded-full flex-shrink-0"
        style={{ backgroundColor: listening ? "var(--color-success)" : "var(--text-muted)" }}
      />
      {listening ? t("status_card_listening") : t("status_card_off")}
    </span>
  );
}

function ConnectionStatusCard({
  conn_info,
  bridge_running,
  services,
  connected_since,
  port_conflict,
  passwords,
  on_toggle_bridge,
  on_use_alternate_ports,
}: {
  conn_info: ConnectionInfo | null;
  bridge_running: boolean;
  services: BridgeServices;
  connected_since: number | null;
  port_conflict: PortConflict | null;
  passwords: { last_used_at: number | null; last_client: string | null }[];
  on_toggle_bridge: () => void;
  on_use_alternate_ports: () => Promise<void>;
}) {
  const { t } = useTranslation();
  const [moving, set_moving] = useState(false);
  const state = connection_card_state(bridge_running, port_conflict);
  const lines = service_lines(conn_info, services);
  const activity = latest_client_activity(passwords);

  const handle_use_alternate_ports = async () => {
    set_moving(true);
    try {
      await on_use_alternate_ports();
    } finally {
      set_moving(false);
    }
  };

  const title = state === "connected"
    ? t("status_card_connected_title")
    : state === "error"
      ? t("status_card_error_title")
      : t("status_card_stopped_title");

  const subtitle = state === "connected"
    ? (connected_since ? <ConnectedFor since={connected_since} /> : t("connected"))
    : state === "error" && port_conflict
      ? (port_conflict.held_by_bridge
          ? t("port_conflict_bridge_body", { port: port_conflict.port })
          : t("port_conflict_body", { port: port_conflict.port, service: port_conflict.service }))
      : t("status_card_stopped_body");

  const icon_color = state === "connected" ? "var(--color-success)" : state === "error" ? "var(--color-danger)" : "var(--text-muted)";
  const can_move_ports = state === "error" && port_conflict !== null && !port_conflict.held_by_bridge;

  return (
    <IslandSection className="mb-6" data-search-group="connection" data-status-state={state} divided>
      <IslandBlockRow>
        <div className="flex items-start justify-between gap-4" role={state === "error" ? "alert" : "status"}>
          <div className="flex items-start gap-3 min-w-0">
            <span className="flex-shrink-0 mt-0.5" style={{ color: icon_color }}>
              {state === "connected"
                ? <SignalIcon className="w-5 h-5" />
                : state === "error"
                  ? <ExclamationTriangleIcon className="w-5 h-5" />
                  : <SignalSlashIcon className="w-5 h-5" />}
            </span>
            <div className="min-w-0">
              <p className="text-[15px] font-semibold text-txt-primary leading-tight">{title}</p>
              {state === "error" && port_conflict && (
                <p className="text-[13px] font-medium text-txt-secondary mt-1">{t("port_conflict_title", { port: port_conflict.port })}</p>
              )}
              <p className="text-[13px] text-txt-muted mt-1 leading-snug">{subtitle}</p>
            </div>
          </div>
          <div className="flex flex-shrink-0 items-center gap-2">
            {can_move_ports && (
              <Button variant="depth" size="md" disabled={moving} onClick={handle_use_alternate_ports}>
                {moving ? t("saving") : t("port_conflict_use_other_ports")}
              </Button>
            )}
            <Button
              variant={state === "connected" || can_move_ports ? "secondary" : "depth"}
              size="md"
              onClick={on_toggle_bridge}
            >
              {state === "connected" ? t("disconnect") : t("connect")}
            </Button>
          </div>
        </div>
      </IslandBlockRow>
      <IslandBlockRow>
        <p className="text-[15px] text-txt-primary mb-2">{t("status_card_services")}</p>
        <div className="grid grid-cols-[minmax(0,auto)_minmax(0,1fr)_auto] items-center gap-x-6 gap-y-2">
          {lines.map((line) => (
            <div key={line.name} className="contents" data-service={line.name}>
              <span className="text-[13px] text-txt-secondary">{t(`status_card_service_${line.name}`)}</span>
              <span className="text-[13px] text-txt-muted font-mono truncate">{line.address}</span>
              <ServiceStatus listening={line.listening} />
            </div>
          ))}
        </div>
      </IslandBlockRow>
      <IslandRow
        label={t("status_card_last_client")}
        value={activity
          ? (activity.client
              ? t("status_card_last_client_value", { client: activity.client, time: format_relative_time(activity.at) })
              : format_relative_time(activity.at))
          : t("status_card_no_client_yet")}
      />
    </IslandSection>
  );
}

function InsecureSignInNotice({
  attempt,
  on_dismiss,
}: {
  attempt: InsecureSignIn;
  on_dismiss: () => void;
}) {
  const { t } = useTranslation();
  return (
    <div
      role="alert"
      className="aster_island flex items-start gap-3 px-[var(--aster-island-row-pad-x)] py-3.5 mb-6"
    >
      <ExclamationTriangleIcon className="w-5 h-5 flex-shrink-0 mt-0.5" style={{ color: "var(--color-danger)" }} />
      <div className="min-w-0 flex-1">
        <p className="text-[15px] font-medium text-txt-primary leading-tight">{t("insecure_sign_in_title")}</p>
        <p className="text-[13px] text-txt-muted mt-1">
          {t("insecure_sign_in_body", {
            protocol: attempt.protocol.toUpperCase(),
            date: new Date(attempt.at * 1000).toLocaleDateString(undefined, { dateStyle: "medium" }),
            time: new Date(attempt.at * 1000).toLocaleTimeString(undefined, { timeStyle: "short" }),
          })}
        </p>
      </div>
      <button type="button" onClick={on_dismiss} className="press_scale flex-shrink-0 p-1 -m-1 rounded-full text-txt-muted hover:text-txt-primary" aria-label={t("dismiss")}>
        <XMarkIcon className="w-4 h-4" />
      </button>
    </div>
  );
}

function UnverifiedKeysNotice({
  count,
  on_dismiss,
}: {
  count: number;
  on_dismiss: () => void;
}) {
  const { t } = useTranslation();
  return (
    <div
      role="status"
      className="aster_island flex items-start gap-3 px-[var(--aster-island-row-pad-x)] py-3.5 mb-6"
    >
      <InformationCircleIcon className="w-5 h-5 flex-shrink-0 mt-0.5 text-txt-muted" />
      <div className="min-w-0 flex-1">
        <p className="text-[15px] font-medium text-txt-primary leading-tight">{t("unverified_keys_title")}</p>
        <p className="text-[13px] text-txt-muted mt-1">{t("unverified_keys_body", { count })}</p>
      </div>
      <button type="button" onClick={on_dismiss} className="press_scale flex-shrink-0 p-1 -m-1 rounded-full text-txt-muted hover:text-txt-primary" aria-label={t("dismiss")}>
        <XMarkIcon className="w-4 h-4" />
      </button>
    </div>
  );
}

function ConfigPanel({
  email,
  display_name,
  profile_picture,
  profile_color,
  conn_info,
  bridge_running,
  services,
  passwords,
  on_toggle_bridge,
  connected_since,
  sync_progress,
  import_progress,
  on_dismiss_import,
  port_conflict,
  on_use_alternate_ports,
  insecure_sign_in,
  on_dismiss_insecure_sign_in,
  unverified_recipient_keys,
  on_dismiss_unverified_recipient_keys,
}: {
  email: string | null;
  display_name: string | null;
  profile_picture: string | null;
  profile_color: string | null;
  conn_info: ConnectionInfo | null;
  bridge_running: boolean;
  services: BridgeServices;
  passwords: { last_used_at: number | null; last_client: string | null }[];
  on_toggle_bridge: () => void;
  connected_since: number | null;
  sync_progress: SyncProgress | null;
  import_progress: ImportProgress | null;
  on_dismiss_import: () => void;
  port_conflict: PortConflict | null;
  on_use_alternate_ports: () => Promise<void>;
  insecure_sign_in: InsecureSignIn | null;
  on_dismiss_insecure_sign_in: () => void;
  unverified_recipient_keys: number;
  on_dismiss_unverified_recipient_keys: () => void;
}) {
  const { t } = useTranslation();
  const imap_host = conn_info?.imap_host || "127.0.0.1";
  const imap_port = String(conn_info?.imap_port || 1143);
  const smtp_host = conn_info?.smtp_host || "127.0.0.1";
  const smtp_port = String(conn_info?.smtp_port || 1025);
  const jmap_host = conn_info?.jmap_host || "127.0.0.1";
  const jmap_port = String(conn_info?.jmap_port || 1080);
  const jmap_url = conn_info?.jmap_url || `http://${jmap_host}:${jmap_port}/jmap/session`;
  const jmap_enabled = conn_info?.jmap_enabled ?? true;
  const tls_enabled = conn_info?.tls_enabled ?? false;
  const imap_security = tls_enabled ? "STARTTLS" : t("field_none");
  const smtp_security = tls_enabled ? "STARTTLS" : t("field_none");
  const imap_implicit_tls_port = String(conn_info?.imap_implicit_tls_port || 1993);
  const smtp_implicit_tls_port = String(conn_info?.smtp_implicit_tls_port || 1465);
  const jmap_https_enabled = conn_info?.jmap_https_enabled ?? false;
  const carddav_port = String(conn_info?.carddav_port || 1081);
  const carddav_url = conn_info?.carddav_url || `http://127.0.0.1:${carddav_port}/`;
  const caldav_url = conn_info?.caldav_url || `http://127.0.0.1:${carddav_port}/calendars/user/`;
  const carddav_enabled = conn_info?.carddav_enabled ?? true;
  const pop3_host = imap_host;
  const pop3_port = String(conn_info?.pop3_port || 1110);
  const pop3s_port = String(conn_info?.pop3s_port || 1995);

  const email_value = email || "-";


  return (
    <div className="p-6 mx-auto max-w-3xl">
      <div className="flex items-center gap-3 mb-6">
        <UserAvatar
          email={email || ""}
          profile_picture={profile_picture}
          profile_color={profile_color}
          display_name={display_name}
          size={40}
        />
        <div className="min-w-0 flex-1">
          <p className="text-[15px] font-semibold text-txt-primary truncate">{display_name || email?.split("@")[0] || "-"}</p>
          <p className="text-[13px] text-txt-muted truncate">{email_value}</p>
        </div>
      </div>

      <ConnectionStatusCard
        bridge_running={bridge_running}
        conn_info={conn_info}
        connected_since={connected_since}
        on_toggle_bridge={on_toggle_bridge}
        on_use_alternate_ports={on_use_alternate_ports}
        passwords={passwords}
        port_conflict={port_conflict}
        services={services}
      />

      {insecure_sign_in && (
        <InsecureSignInNotice attempt={insecure_sign_in} on_dismiss={on_dismiss_insecure_sign_in} />
      )}
      {unverified_recipient_keys > 0 && (
        <UnverifiedKeysNotice count={unverified_recipient_keys} on_dismiss={on_dismiss_unverified_recipient_keys} />
      )}

      {bridge_running && sync_progress && (
        <div className="aster_island px-[var(--aster-island-row-pad-x)] py-3.5 mb-6">
          <div className="flex items-end justify-between mb-1.5 gap-3">
            <span className="flex items-center gap-1.5 text-xs font-medium text-txt-primary truncate min-w-0">
              <svg className="w-3.5 h-3.5 text-brand animate-spin flex-shrink-0" fill="none" viewBox="0 0 24 24">
                <circle className="opacity-25" cx="12" cy="12" r="10" stroke="currentColor" strokeWidth="3" />
                <path className="opacity-90" fill="currentColor" d="M12 2a10 10 0 0 1 10 10h-3a7 7 0 0 0-7-7V2z" />
              </svg>
              <span className="truncate">{sync_progress.history ? t("indexing_history") : t("syncing_folder", { folder: sync_progress.folder })}</span>
            </span>
            <span className="text-xs font-normal text-txt-muted tabular-nums flex-shrink-0 leading-none">
              {sync_progress.folder_total && sync_progress.folder_total > 0
                ? `${(sync_progress.folder_done ?? 0).toLocaleString()} / ${sync_progress.folder_total.toLocaleString()}`
                : `${sync_progress.done.toLocaleString()} / ${sync_progress.total.toLocaleString()}`}
            </span>
          </div>
          <div className="h-1.5 rounded-full overflow-hidden bg-[var(--aster-field-bg)]">
            <div
              className="h-full rounded-full bg-brand transition-all duration-500 ease-out"
              style={{ width: `${sync_bar_fraction(sync_progress) * 100}%` }}
            />
          </div>
        </div>
      )}

      {bridge_running && import_progress && (import_progress.active || import_progress.imported > 0) && (
        <ImportPanel progress={import_progress} on_dismiss={on_dismiss_import} />
      )}

      <div>
        <ServerCard title={t("section_incoming")} icon={<InboxArrowDownIcon />} search_group="incoming">
          <InfoRow label={t("field_protocol")} value="IMAP" copy={false} />
          <InfoRow label={t("field_hostname")} value={imap_host} search_id="incoming_hostname" />
          <InfoRow label={t("field_port")} value={imap_port} search_id="incoming_port" />
          <InfoRow label={t("field_connection_security")} value={imap_security} copy={false} mono={false} search_id="incoming_security" />
          {tls_enabled && <InfoRow label={t("field_implicit_tls_port")} value={imap_implicit_tls_port} search_id="incoming_implicit_tls_port" />}
          <InfoRow label={t("field_auth_method")} value={t("field_normal_password")} copy={false} mono={false} search_id="incoming_auth_method" />
          <InfoRow label={t("field_username")} value={email_value} search_id="incoming_username" />
        </ServerCard>

        <ServerCard title={t("section_outgoing")} icon={<PaperAirplaneIcon />} search_group="outgoing">
          <InfoRow label={t("field_hostname")} value={smtp_host} search_id="outgoing_hostname" />
          <InfoRow label={t("field_port")} value={smtp_port} search_id="outgoing_port" />
          <InfoRow label={t("field_connection_security")} value={smtp_security} copy={false} mono={false} search_id="outgoing_security" />
          {tls_enabled && <InfoRow label={t("field_implicit_tls_port")} value={smtp_implicit_tls_port} search_id="outgoing_implicit_tls_port" />}
        </ServerCard>

        <ServerCard title={jmap_enabled ? t("section_jmap") : t("section_jmap_disabled")} icon={<GlobeAltIcon />} hint={t("jmap_hint")} search_group="jmap">
          <InfoRow label={t("field_protocol")} value={t("field_jmap_protocol")} copy={false} mono={false} />
          <InfoRow label={t("field_session_url")} value={jmap_url} search_id="jmap_session_url" />
          <InfoRow label={t("field_hostname")} value={jmap_host} search_id="jmap_hostname" />
          <InfoRow label={t("field_port")} value={jmap_port} search_id="jmap_port" />
          <InfoRow label={t("field_authentication")} value={t("field_http_basic")} copy={false} mono={false} />
          <InfoRow label={t("field_username")} value={email_value} search_id="jmap_username" />
          <InfoRow label={t("field_password")} value={t("field_password_hint")} copy={false} mono={false} />
        </ServerCard>

        <ServerCard title={carddav_enabled ? t("section_carddav") : t("section_carddav_disabled")} icon={<UserGroupIcon />} hint={t("carddav_hint")} search_group="carddav">
          <InfoRow label={t("field_protocol")} value={t("field_carddav_protocol")} copy={false} mono={false} />
          <InfoRow label={t("field_carddav_url")} value={carddav_url} search_id="carddav_url" />
          <InfoRow label={t("field_caldav_url")} value={caldav_url} search_id="carddav_caldav_url" />
          <InfoRow label={t("field_hostname")} value="127.0.0.1" search_id="carddav_hostname" />
          <InfoRow label={t("field_port")} value={carddav_port} search_id="carddav_port" />
          <InfoRow label={t("field_authentication")} value={t("field_http_basic")} copy={false} mono={false} />
          <InfoRow label={t("field_username")} value={email_value} search_id="carddav_username" />
          <InfoRow label={t("field_password")} value={t("field_password_hint")} copy={false} mono={false} />
        </ServerCard>

        <ServerCard title={t("section_pop3")} icon={<ArrowDownTrayIcon />} search_group="pop3">
          <InfoRow label={t("field_hostname")} value={pop3_host} search_id="pop3_hostname" />
          <InfoRow label={t("field_port")} value={pop3_port} search_id="pop3_port" />
          <InfoRow label={t("field_connection_security")} value={t("field_none")} copy={false} mono={false} search_id="pop3_security" />
          {tls_enabled && <InfoRow label={t("field_implicit_tls_port")} value={pop3s_port} search_id="pop3_implicit_tls_port" />}
          <InfoRow label={t("field_username")} value={email_value} search_id="pop3_username" />
        </ServerCard>

        {tls_enabled && (
          <TlsInfoBlock jmap_https_enabled={jmap_https_enabled} />
        )}
      </div>
    </div>
  );
}

function use_tls_trust(active = true) {
  const { t } = useTranslation();
  const [status, set_status] = useState<api.TlsTrustStatus | null>(null);
  const [busy, set_busy] = useState(false);
  useEffect(() => {
    if (!active) return;
    let cancelled = false;
    api.get_tls_trust_status().then((next) => { if (!cancelled) set_status(next); }).catch(() => {});
    return () => { cancelled = true; };
  }, [active]);
  const trust = useCallback(async () => {
    if (busy) return;
    set_busy(true);
    try {
      const result = await api.trust_tls_cert();
      const message = tls_trust_message(result);
      show_toast(t(message.key), message.tone, 4000);
      if (result.trusted) set_status({ supported: true, trusted: true });
    } catch {
      show_toast(t("tls_trust_toast_failed"), "error", 4000);
    } finally {
      set_busy(false);
    }
  }, [busy, t]);
  return { status, busy, trust, visible: tls_trust_visible(status) };
}

function TlsTrustButton({ busy, on_trust }: { busy: boolean; on_trust: () => void }) {
  const { t } = useTranslation();
  return (
    <Button size="sm" variant="secondary" disabled={busy} onClick={on_trust}>
      {busy ? t("tls_trust_button_busy") : t("tls_trust_button")}
    </Button>
  );
}

function TlsInfoBlock({
  jmap_https_enabled,
}: {
  jmap_https_enabled: boolean;
}) {
  const { t } = useTranslation();
  const [tls_info, set_tls_info] = useState<api.TlsInfo | null>(null);
  useEffect(() => {
    let cancelled = false;
    api.get_tls_info().then((info) => { if (!cancelled) set_tls_info(info); }).catch(() => {});
    return () => { cancelled = true; };
  }, []);
  const tls_trust = use_tls_trust();
  const fingerprint = tls_info?.fingerprint_sha256 || t("tls_unavailable");
  const cert_path = tls_info?.cert_path || t("tls_unavailable");
  return (
    <ServerCard title={t("section_tls")} icon={<LockClosedIcon />} hint={t("tls_hint")} search_group="tls">
      <InfoRow label={t("tls_status")} value={t("tls_enabled")} copy={false} mono={false} />
      <InfoRow label={t("tls_cert_sha256")} value={fingerprint} copy={!!tls_info?.fingerprint_sha256} mono={!!tls_info?.fingerprint_sha256} search_id="tls_fingerprint" />
      <IslandRow
        data-search-id="tls_cert_path"
        description={<span className={tls_info?.cert_path ? "font-mono" : ""} title={cert_path}>{cert_path.split(/[/\\]/).pop() ?? cert_path}</span>}
        label={t("tls_cert_path")}
        trailing={tls_info?.cert_path ? (
          <Button size="sm" variant="secondary" onClick={() => api.open_tls_cert().catch(() => {})}>
            {t("tls_open_cert_folder")}
          </Button>
        ) : undefined}
      />
      {tls_trust.visible && (
        <IslandRow
          description={tls_trust.status?.trusted ? t("tls_trust_desc_trusted") : t("tls_trust_desc")}
          label={t("tls_trust_label")}
          trailing={tls_trust.status?.trusted ? undefined : <TlsTrustButton busy={tls_trust.busy} on_trust={tls_trust.trust} />}
        />
      )}
      <InfoRow label={t("tls_jmap_scheme")} value={jmap_https_enabled ? "https://" : "http://"} copy={false} />
    </ServerCard>
  );
}


function PasswordsPanel({
  passwords,
  on_generate_password,
  on_delete_password,
}: {
  passwords: { id: string; label: string; created_at: string; last_used_at: number | null; last_client: string | null; use_count: number }[];
  on_generate_password: (label: string) => Promise<string | null>;
  on_delete_password: (id: string) => Promise<void>;
}) {
  const { t } = useTranslation();
  const [new_password_label, set_new_password_label] = useState("");
  const [generated_password, set_generated_password] = useState<string | null>(null);
  const [generating, set_generating] = useState(false);
  const [delete_target, set_delete_target] = useState<{ id: string; label: string } | null>(null);
  const delete_display = use_frozen(delete_target);
  const [deleting, set_deleting] = useState(false);

  useEffect(() => {
    if (!generated_password) return;
    const timer = window.setTimeout(() => set_generated_password(null), 60_000);
    return () => window.clearTimeout(timer);
  }, [generated_password]);

  useEffect(() => {
    return () => set_generated_password(null);
  }, []);

  const handle_copy = async (value: string) => {
    try {
      await copy_secret(value);
      show_toast(t("copied_to_clipboard"), "success");
    } catch {
      show_toast(t("failed_to_copy"), "error");
    }
  };

  const handle_generate = async () => {
    set_generating(true);
    const label = new_password_label.trim() || t("app_password_default_label");
    const password = await on_generate_password(label);
    if (password) { set_generated_password(password); set_new_password_label(""); }
    set_generating(false);
  };

  const handle_delete = async () => {
    if (!delete_target) return;
    set_deleting(true);
    await on_delete_password(delete_target.id);
    set_deleting(false);
    set_delete_target(null);
  };

  return (
    <div className="p-6 mx-auto max-w-3xl">
      <h2 className="text-[20px] font-semibold text-txt-primary mb-6">{t("passwords_title")}</h2>

      {generated_password && (
        <IslandSection className="mb-6" tone="accent" title={t("password_created_banner")} footer={t("password_copy_hint")}
          trailing={
            <button type="button" className="press_scale h-7 w-7 flex items-center justify-center rounded-full text-txt-muted transition-colors duration-150 hover:bg-[var(--aster-field-hover)] hover:text-txt-primary focus:outline-none focus-visible:ring-2 focus-visible:ring-edge-primary" aria-label={t("dismiss")} onClick={() => set_generated_password(null)}>
              <XMarkIcon className="w-4 h-4" />
            </button>
          }
        >
          <IslandRow
            className="[&_.aster_island_row_text]:min-w-0"
            label={<code className="font-mono text-[15px] text-txt-primary select-all break-all">{generated_password}</code>}
            trailing={<Button variant="depth" size="sm" onClick={() => void handle_copy(generated_password)}>{t("copy")}</Button>}
          />
        </IslandSection>
      )}

      <IslandSection className="mb-6" data-search-group="new_password" description={t("passwords_subtitle")} title={t("passwords_new_section")}>
        <IslandBlockRow>
          <div className="flex gap-2 items-stretch">
            <input
              className="bridge_field flex-1 h-9 px-3 text-[15px] text-txt-primary placeholder-txt-muted focus:outline-none"
              placeholder={t("password_label_placeholder")}
              type="text"
              value={new_password_label}
              onChange={(e) => set_new_password_label(e.target.value)}
              onKeyDown={(e) => { if (e.key === "Enter") handle_generate(); }}
            />
            <Button is_loading={generating} variant="depth" size="md" onClick={handle_generate}>
              {t("generate")}
            </Button>
          </div>
          <div className="flex flex-wrap items-center gap-1.5 mt-3">
            {["Thunderbird", "Outlook", "Apple Mail", "iPhone", "iPad", "Android"].map(s => (
              <button
                key={s}
                type="button"
                className="press_layer text-[13px] h-7 px-3 rounded-full bg-[var(--aster-field-bg)] text-txt-secondary transition-colors hover:bg-[var(--aster-field-hover)] hover:text-txt-primary"
                onClick={() => set_new_password_label(s)}
              >
                {s}
              </button>
            ))}
          </div>
        </IslandBlockRow>
      </IslandSection>

      <IslandSection className="mb-6" data-search-group="saved_passwords" divided title={t("passwords_saved_section")}>
        {passwords.length === 0 ? (
          <IslandEmpty description={t("no_passwords_hint")} title={t("no_passwords")} />
        ) : passwords.map((pw) => {
          const last_used_label = pw.last_used_at
            ? pw.last_client
              ? t("last_used_from", { time: format_relative_time(pw.last_used_at), client: pw.last_client })
              : t("last_used", { time: format_relative_time(pw.last_used_at) })
            : t("never_used");
          return (
            <IslandRow
              key={pw.id}
              data-search-id={"app_password_" + pw.id}
              description={<span title={last_used_label}>{t("created_date", { date: format_date(pw.created_at) })} - {last_used_label}</span>}
              label={pw.label}
              trailing={<Button variant="secondary" size="sm" onClick={() => set_delete_target(pw)}>{t("delete")}</Button>}
            />
          );
        })}
      </IslandSection>

      <Modal open={!!delete_target} on_close={() => set_delete_target(null)}>
        <p className="text-base font-semibold text-txt-primary">{t("delete_password_title")}</p>
        <ModalBody>{t("delete_password_confirm", { label: delete_display?.label ?? "" })}</ModalBody>
        <ModalActions>
          <Button variant="ghost" size="md" onClick={() => set_delete_target(null)}>{t("cancel")}</Button>
          <Button is_loading={deleting} variant="destructive" size="md" onClick={handle_delete}>{t("delete")}</Button>
        </ModalActions>
      </Modal>
    </div>
  );
}

const BUILTIN_TAG_DEFAULT_KEYS = ["builtin_tag_important", "builtin_tag_work", "builtin_tag_personal", "builtin_tag_to_do", "builtin_tag_later"];

function BuiltinTagsGroup() {
  const { t } = useTranslation();
  const [data, set_data] = useState<api.BuiltinTagSlots | null>(null);
  const [saving, set_saving] = useState<number | null>(null);
  const [creating, set_creating] = useState<number | null>(null);
  const [new_name, set_new_name] = useState("");

  useEffect(() => {
    let cancelled = false;
    api.get_builtin_tag_slots()
      .then((d) => { if (!cancelled) set_data(d); })
      .catch(() => {});
    return () => { cancelled = true; };
  }, []);

  if (!data || data.labels.length === 0) return null;

  const label_name = (token: string | null) => data.labels.find((l) => l.tag_token === token)?.name ?? null;

  const create_label = async (slot: number) => {
    const name = new_name.trim();
    if (!name || saving !== null) return;
    set_saving(slot);
    try {
      set_data(await api.create_builtin_tag_label(slot, name));
      set_creating(null);
      set_new_name("");
      show_toast(t("builtin_tags_updated"), "success");
    } catch (e) {
      const code = String(e);
      show_toast(
        code.includes("label_limit") ? t("builtin_tag_label_limit") : code.includes("label_invalid") ? t("builtin_tag_label_invalid") : t("failed_to_update"),
        "error",
      );
    } finally {
      set_saving(null);
    }
  };

  const choose = async (slot: number, value: string) => {
    if (saving !== null) return;
    if (value === "create") {
      set_creating(slot);
      set_new_name("");
      return;
    }
    set_creating(null);
    const mode: api.BuiltinTagMode = value === "auto" || value === "off" ? value : "label";
    const token = mode === "label" ? value.slice("label:".length) : null;
    set_saving(slot);
    try {
      set_data(await api.set_builtin_tag_slot(slot, mode, token));
      show_toast(t("builtin_tags_updated"), "success");
    } catch {
      show_toast(t("failed_to_update"), "error");
    } finally {
      set_saving(null);
    }
  };

  return (
    <SettingsGroup title={t("section_builtin_tags")} icon={<TagIcon />} hint={t("builtin_tags_hint")} search_group="builtin_tags">
      {data.slots.map((entry) => {
        const matched = label_name(entry.matched_token);
        const value = entry.mode === "label" && entry.chosen_token ? `label:${entry.chosen_token}` : entry.mode === "off" ? "off" : "auto";
        return (
          <div key={entry.slot}>
          <SettingRow
            label={t("builtin_tag_slot", { slot: entry.slot })}
            sublabel={t("builtin_tag_default_name", { name: t(BUILTIN_TAG_DEFAULT_KEYS[entry.slot - 1] ?? "builtin_tag_later") })}
          >
            <Select value={value} disabled={saving !== null} onValueChange={(v) => void choose(entry.slot, v)}>
              <SelectTrigger aria-label={t("builtin_tag_slot", { slot: entry.slot })} className="w-auto max-w-[320px]">
                <SelectValue />
              </SelectTrigger>
              <SelectContent align="end">
                <SelectItem className="press_layer" value="auto">
                  {entry.mode === "auto" && matched ? t("builtin_tag_auto_matched", { label: matched }) : t("builtin_tag_auto")}
                </SelectItem>
                {data.labels.map((l) => (
                  <SelectItem className="press_layer" key={l.tag_token} value={`label:${l.tag_token}`}>{l.name}</SelectItem>
                ))}
                <SelectItem className="press_layer" value="create">{t("builtin_tag_new_label")}</SelectItem>
                <SelectItem className="press_layer" value="off">{t("builtin_tag_off")}</SelectItem>
              </SelectContent>
            </Select>
          </SettingRow>
          {creating === entry.slot && (
            <form
              className="flex items-center gap-2 px-[var(--aster-island-row-pad-x)] pb-3"
              onSubmit={(e) => { e.preventDefault(); void create_label(entry.slot); }}
            >
              <input
                type="text"
                autoFocus
                value={new_name}
                maxLength={100}
                onChange={(e) => set_new_name(e.target.value)}
                aria-label={t("builtin_tag_new_label_name")}
                placeholder={t("builtin_tag_new_label_name")}
                className="bridge_field flex-1 h-8 px-2.5 text-[13px] text-txt-primary placeholder-txt-muted focus:outline-none"
              />
              <Button type="submit" variant="depth" is_loading={saving === entry.slot} disabled={!new_name.trim() || saving !== null}>
                {t("builtin_tag_create")}
              </Button>
              <Button type="button" variant="secondary" onClick={() => set_creating(null)}>
                {t("cancel")}
              </Button>
            </form>
          )}
          </div>
        );
      })}
    </SettingsGroup>
  );
}

function IdentitiesGroup() {
  const { t } = useTranslation();
  const [identities, set_identities] = useState<api.SendIdentity[] | null>(null);
  const [query, set_query] = useState("");
  const [default_sender, set_default_sender_state] = useState<string | null>(null);
  const [saving, set_saving] = useState(false);

  useEffect(() => {
    let cancelled = false;
    api.list_send_identities()
      .then((list) => { if (!cancelled) set_identities(list); })
      .catch(() => { if (!cancelled) set_identities([]); });
    api.get_default_sender()
      .then((d) => { if (!cancelled) set_default_sender_state(d); })
      .catch(() => {});
    return () => { cancelled = true; };
  }, []);

  const enabled = (identities ?? []).filter((i) => i.enabled);
  const all_sending_off = enabled.length > 0 && enabled.every((i) => i.sending_disabled);
  if (identities !== null && enabled.length <= 1 && !all_sending_off) return null;

  const primary = enabled.find((i) => i.kind === "primary");
  const resolved_default =
    enabled.find((i) => i.sender_id === default_sender)?.sender_id
    ?? primary?.sender_id
    ?? null;

  const make_primary = async (sid: string) => {
    if (sid === resolved_default || saving) return;
    if (enabled.find((i) => i.sender_id === sid)?.sending_disabled) {
      show_toast(t("identity_sending_off_hint"), "error");
      return;
    }
    const prev = default_sender;
    set_saving(true);
    set_default_sender_state(sid);
    try {
      await api.set_default_sender(sid);
      show_toast(t("primary_address_updated"), "success");
    } catch {
      set_default_sender_state(prev);
      show_toast(t("failed_to_update"), "error");
    } finally {
      set_saving(false);
    }
  };


  const q = query.trim().toLowerCase();
  const filtered = q ? enabled.filter((i) => i.address.toLowerCase().includes(q)) : enabled;

  const copy_all = async () => {
    try {
      await navigator.clipboard.writeText(enabled.map((i) => i.address).join("\n"));
      show_toast(t("copied_to_clipboard"), "success");
    } catch {
      show_toast(t("failed_to_copy"), "error");
    }
  };

  return (
    <IslandSection
      className="mb-6"
      data-search-group="send_addresses"
      divided
      footer={t("send_addresses_hint")}
      title={identities !== null ? `${t("section_send_addresses")} (${enabled.length})` : t("section_send_addresses")}
      trailing={enabled.length > 3 ? <Button variant="ghost" size="sm" onClick={copy_all}>{t("copy_all")}</Button> : undefined}
    >
      {enabled.length > 6 && (
        <IslandBlockRow>
          <input
            type="text"
            value={query}
            onChange={(e) => set_query(e.target.value)}
            placeholder={t("search_addresses")}
            className="bridge_field w-full h-9 px-3 text-[15px] text-txt-primary placeholder-txt-muted focus:outline-none"
          />
        </IslandBlockRow>
      )}
      {all_sending_off && (
        <IslandBlockRow>
          <SettingNote tone="warning">{t("all_sending_off")}</SettingNote>
        </IslandBlockRow>
      )}
      {identities === null ? (
        <IslandRow description={t("loading")} label={t("section_send_addresses")} />
      ) : filtered.length === 0 ? (
        <IslandEmpty title={t("no_matching_addresses")} />
      ) : (
        filtered.map((id) => {
          const is_primary = id.sender_id === resolved_default;
          const kind_text = id.kind === "primary" ? t("identity_primary") : id.kind === "custom_domain" ? t("identity_custom_domain") : t("identity_alias");
          return (
            <IslandRow
              key={`${id.kind}:${id.address}`}
              description={id.sending_disabled ? `${kind_text} - ${t("identity_sending_off")}` : kind_text}
              label={<span className="truncate">{id.address}</span>}
              trailing={
                <div className="flex items-center gap-2">
                  {is_primary ? (
                    <span
                      className="text-[10px] font-semibold px-2 py-0.5 rounded-full uppercase tracking-wider flex-shrink-0"
                      style={{
                        color: "white",
                        background:
                          "linear-gradient(180deg, var(--accent-mix-w80, #629bf8) 0%, var(--accent-color) 50%, var(--accent-mix-b80, #2f68c5) 100%)",
                        boxShadow:
                          "0 1px 2px rgba(0,0,0,0.2), inset 0 1px 0 rgba(255,255,255,0.15)",
                      }}
                    >
                      {t("identity_default")}
                    </span>
                  ) : (
                    <Button
                      disabled={saving || id.sending_disabled}
                      size="sm"
                      title={id.sending_disabled ? t("identity_sending_off_hint") : undefined}
                      variant="secondary"
                      onClick={() => make_primary(id.sender_id)}
                    >
                      {t("set_as_primary")}
                    </Button>
                  )}
                  <CopyIconButton value={id.address} />
                </div>
              }
            />
          );
        })
      )}
    </IslandSection>
  );
}

function SettingsPanel({ on_reset, conn_info, email, bridge_running }: { on_reset: () => Promise<void>; conn_info: ConnectionInfo | null; email: string | null; bridge_running: boolean }) {
  const { t } = useTranslation();
  const [autostart, set_autostart] = useState(false);
  const [autostart_loading, set_autostart_loading] = useState(true);
  const [close_to_tray, set_close_to_tray] = useState(true);
  const [service_mode, set_service_mode] = useState(false);
  const [service_mode_loading, set_service_mode_loading] = useState(true);
  const [full_history, set_full_history] = useState(true);
  const [full_history_loading, set_full_history_loading] = useState(true);
  const [require_post_quantum, set_require_post_quantum] = useState(false);
  const [update_info, set_update_info] = useState<UpdateInfo | null>(null);
  const [update_checking, set_update_checking] = useState(false);
  const { state: update_install_state, start: start_update_install } = use_update_installer();
  const update_installing = update_install_state.phase !== "idle" && update_install_state.phase !== "failed";
  const [app_version, set_app_version] = useState("");
  const [show_reset_modal, set_show_reset_modal] = useState(false);
  const [resetting, set_resetting] = useState(false);
  const [imap_port, set_imap_port] = useState(conn_info?.imap_port?.toString() ?? "1143");
  const [smtp_port, set_smtp_port] = useState(conn_info?.smtp_port?.toString() ?? "1025");
  const [ports_dirty, set_ports_dirty] = useState(false);
  const [saving_ports, set_saving_ports] = useState(false);
  const [data_dir, set_data_dir] = useState("");
  const [setup_client, set_setup_client] = useState<string | null>(null);
  const setup_display = use_frozen(setup_client);
  const apple_mail_trust = use_tls_trust(setup_client === "Apple Mail");
  const [show_repair_modal, set_show_repair_modal] = useState(false);
  const [repairing, set_repairing] = useState(false);
  const [show_recipient_key_modal, set_show_recipient_key_modal] = useState(false);
  const [recipient_key_address, set_recipient_key_address] = useState("");
  const [accepting_recipient_key, set_accepting_recipient_key] = useState(false);
  const [recipient_key_fingerprint, set_recipient_key_fingerprint] = useState<string | null>(null);
  const [recipient_key_changed, set_recipient_key_changed] = useState(false);
  const [recipient_key_retired, set_recipient_key_retired] = useState(false);
  const [logs_open, set_logs_open] = useState(false);
  const [log_lines, set_log_lines] = useState<string[]>([]);
  const [logs_loading, set_logs_loading] = useState(false);
  const [copying_bundle, set_copying_bundle] = useState(false);
  const log_container_ref = useRef<HTMLDivElement>(null);
  const [outbox_items, set_outbox_items] = useState<api.OutboxItem[]>([]);
  const [outbox_retrying_id, set_outbox_retrying_id] = useState<number | null>(null);

  useEffect(() => {
    if (log_container_ref.current) {
      log_container_ref.current.scrollTop = log_container_ref.current.scrollHeight;
    }
  }, [log_lines]);

  const sanitize_error = (e: string): string => {
    const first_line = e.split('\n')[0].trim();
    return first_line.length > 120 ? first_line.slice(0, 117) + '...' : first_line;
  };

  const load_outbox = useCallback(async () => {
    try {
      const items = await api.outbox_list();
      set_outbox_items(items);
    } catch {
      set_outbox_items([]);
    }
  }, []);

  useEffect(() => {
    load_outbox();
    const timer = window.setInterval(load_outbox, 15000);
    return () => window.clearInterval(timer);
  }, [load_outbox]);

  const handle_outbox_retry = async (id: number) => {
    set_outbox_retrying_id(id);
    try {
      await api.outbox_retry_now(id);
      show_toast(t("toast_retry_queued"), "success");
      setTimeout(load_outbox, 1500);
    } catch {
      show_toast(t("toast_retry_failed"), "error");
    }
    set_outbox_retrying_id(null);
  };

  const handle_repair = async () => {
    set_repairing(true);
    try {
      await api.repair_cache();
      show_toast(t("toast_cache_rebuilt"), "success");
      set_show_repair_modal(false);
    } catch {
      show_toast(t("toast_repair_failed"), "error");
    }
    set_repairing(false);
  };

  const show_recipient_key_fingerprint = (fingerprint: string | null, changed: boolean, retired: boolean = false) => {
    set_recipient_key_fingerprint(fingerprint);
    set_recipient_key_changed(changed);
    set_recipient_key_retired(retired);
  };

  const close_recipient_key_modal = () => {
    set_show_recipient_key_modal(false);
    show_recipient_key_fingerprint(null, false);
  };

  const handle_check_recipient_key = async () => {
    const address = recipient_key_address.trim();
    if (!/^[^\s@]+@[^\s@]+$/.test(address)) {
      show_toast(t("toast_recipient_key_invalid"), "error");
      return;
    }
    set_accepting_recipient_key(true);
    try {
      const shown = await api.recipient_key_fingerprint(address);
      show_recipient_key_fingerprint(shown.fingerprint, false, shown.previously_retired);
      if (!shown.fingerprint) show_toast(t("toast_recipient_key_none"), "error");
    } catch {
      show_toast(t("toast_recipient_key_lookup_failed"), "error");
    }
    set_accepting_recipient_key(false);
  };

  const handle_accept_recipient_key = async () => {
    const address = recipient_key_address.trim();
    if (!recipient_key_fingerprint) return;
    set_accepting_recipient_key(true);
    try {
      const result = await api.accept_recipient_key(address, recipient_key_fingerprint);
      if (result.accepted) {
        show_toast(t("toast_recipient_key_accepted"), "success");
        close_recipient_key_modal();
        set_recipient_key_address("");
      } else if (result.retired) {
        show_recipient_key_fingerprint(result.fingerprint, true, true);
      } else {
        show_recipient_key_fingerprint(result.fingerprint, true);
        if (!result.fingerprint) show_toast(t("toast_recipient_key_none"), "error");
      }
    } catch {
      show_toast(t("toast_recipient_key_failed"), "error");
    }
    set_accepting_recipient_key(false);
  };

  const handle_toggle_logs = async () => {
    const next = !logs_open;
    set_logs_open(next);
    if (next) {
      set_logs_loading(true);
      try {
        const lines = await api.get_recent_logs();
        set_log_lines(lines);
      } catch {
        set_log_lines([]);
      }
      set_logs_loading(false);
    }
  };

  const handle_refresh_logs = async () => {
    set_logs_loading(true);
    try {
      const lines = await api.get_recent_logs();
      set_log_lines(lines);
    } catch {
      set_log_lines([]);
    }
    set_logs_loading(false);
  };

  const handle_copy_bundle = async () => {
    set_copying_bundle(true);
    try {
      const blob = await api.copy_diagnostic_bundle();
      try {
        await copy_text(blob);
        show_toast(t("toast_bundle_copied"), "success");
      } catch {
        show_toast(t("toast_bundle_clipboard_failed"), "error");
      }
    } catch {
      show_toast(t("toast_bundle_build_failed"), "error");
    }
    set_copying_bundle(false);
  };

  useEffect(() => {
    api.get_data_directory().then(set_data_dir).catch(() => {});
  }, []);

  useEffect(() => {
    if (conn_info) {
      set_imap_port(conn_info.imap_port.toString());
      set_smtp_port(conn_info.smtp_port.toString());
      set_ports_dirty(false);
    }
  }, [conn_info]);

  const sync_service_settings = useCallback(async () => {
    try {
      const s = await api.get_service_settings();
      set_autostart(s.autostart);
      set_close_to_tray(s.close_to_tray);
      set_service_mode(s.service_mode);
      set_require_post_quantum(s.require_post_quantum);
    } catch {
      return;
    }
  }, []);

  useEffect(() => {
    sync_service_settings().finally(() => {
      set_autostart_loading(false);
      set_service_mode_loading(false);
    });
  }, [sync_service_settings]);

  useEffect(() => {
    import("@tauri-apps/api/app").then(({ getVersion }) => getVersion()).then(set_app_version).catch(() => {});
  }, []);

  useEffect(() => {
    api.get_full_mail_history().then((enabled) => {
      set_full_history(enabled);
      set_full_history_loading(false);
    }).catch(() => set_full_history_loading(false));
  }, []);

  const handle_toggle_full_history = async () => {
    const new_value = !full_history;
    set_full_history(new_value);
    set_full_history_loading(true);
    try {
      await api.set_full_mail_history(new_value);
      if (bridge_running) await api.restart_bridge();
      show_toast(new_value ? t("toast_full_history_on") : t("toast_full_history_off"), "success");
    } catch {
      set_full_history(!new_value);
      show_toast(t("toast_full_history_failed"), "error");
    }
    await api.get_full_mail_history().then(set_full_history).catch(() => {});
    set_full_history_loading(false);
  };

  const handle_toggle_service_mode = async () => {
    const new_value = !service_mode;
    set_service_mode(new_value);
    try {
      await api.set_service_mode(new_value);
      show_toast(new_value ? t("toast_background_mode_on") : t("toast_background_mode_off"), "success");
    } catch {
      set_service_mode(!new_value);
      show_toast(t("toast_background_mode_failed"), "error");
      await sync_service_settings();
    }
  };

  const handle_toggle_require_post_quantum = async () => {
    const new_value = !require_post_quantum;
    set_require_post_quantum(new_value);
    try {
      await api.set_require_post_quantum(new_value);
      show_toast(new_value ? t("toast_require_post_quantum_on") : t("toast_require_post_quantum_off"), "success");
    } catch {
      set_require_post_quantum(!new_value);
      show_toast(t("toast_require_post_quantum_failed"), "error");
      await sync_service_settings();
    }
  };

  const handle_toggle_autostart = async () => {
    const new_value = !autostart;
    set_autostart(new_value);
    set_autostart_loading(true);
    try {
      const enabled = await api.set_autostart_enabled(new_value);
      set_autostart(enabled);
      show_toast(enabled ? t("toast_autolaunch_enabled") : t("toast_autolaunch_disabled"), "success");
    } catch (autostart_error) {
      set_autostart(!new_value);
      const is_windows = navigator.userAgent.includes("Windows");
      if (autostart_error === "autostart_machine_wide" && is_windows) {
        show_toast(t("toast_autolaunch_failed_machine_wide"), "info", 8000);
      } else {
        show_toast(
          autostart_error === "autostart_access_denied"
            ? t("toast_autolaunch_failed_access_denied")
            : t("toast_autolaunch_failed"),
          "error",
          5000,
        );
      }
      await sync_service_settings();
    }
    set_autostart_loading(false);
  };

  const handle_toggle_close_to_tray = async () => {
    const new_value = !close_to_tray;
    set_close_to_tray(new_value);
    try {
      await api.set_close_to_tray(new_value);
      show_toast(new_value ? t("toast_close_to_tray_on") : t("toast_close_to_tray_off"), "success");
    } catch {
      set_close_to_tray(!new_value);
      show_toast(t("toast_close_to_tray_failed"), "error");
      await sync_service_settings();
    }
  };

  const handle_save_ports = async () => {
    const imap = parseInt(imap_port, 10);
    const smtp = parseInt(smtp_port, 10);
    if (isNaN(imap) || isNaN(smtp) || imap < 1024 || imap > 65535 || smtp < 1024 || smtp > 65535) {
      show_toast(t("toast_ports_invalid"), "error");
      return;
    }
    if (imap === smtp) {
      show_toast(t("toast_ports_same"), "error");
      return;
    }
    set_saving_ports(true);
    try {
      await api.update_connection_settings(imap, smtp);
      set_ports_dirty(false);
      if (bridge_running) {
        try {
          await api.restart_bridge();
          show_toast(t("toast_ports_applied"), "success");
        } catch (restart_error) {
          show_toast(restart_error === "port_unavailable" ? t("toast_port_conflict") : t("toast_bridge_status_failed"), "error");
        }
      } else {
        show_toast(t("toast_ports_updated"), "success");
      }
    } catch (save_error) {
      show_toast(
        save_error === "port_shared"
          ? t("toast_port_shared")
          : save_error === "port_reserved"
            ? t("toast_port_reserved")
            : t("toast_ports_failed"),
        "error",
      );
    }
    set_saving_ports(false);
  };

  const handle_check_updates = async () => {
    if (!updates_supported()) return;
    set_update_checking(true);
    try {
      const info = await check_for_update();
      set_update_info(info);
      if (!info) show_toast(t("toast_up_to_date"), "success");
    } catch {
      show_toast(t("toast_update_check_failed"), "error");
    }
    set_update_checking(false);
  };

  useEffect(() => {
    const handler = (e: Event) => {
      if ((e as CustomEvent<string>).detail === "check_updates") handle_check_updates();
    };
    window.addEventListener("aster_menu_action", handler);
    return () => window.removeEventListener("aster_menu_action", handler);
  });

  const handle_reset = async () => {
    set_resetting(true);
    try {
      await on_reset();
      show_toast(t("toast_bridge_data_cleared"), "success");
      set_show_reset_modal(false);
    } catch {
      show_toast(t("toast_reset_failed"), "error");
    }
    set_resetting(false);
  };

  return (
    <div className="p-6 mx-auto max-w-3xl">
      <h2 className="text-[20px] font-semibold text-txt-primary mb-6">{t("settings_title")}</h2>

      <SettingsGroup title={t("section_general")} icon={<Cog6ToothIcon />} search_group="general">
        <SettingRow label={t("launch_on_startup")} search_id="launch_on_startup" sublabel={t("launch_on_startup_hint")}>
          <Toggle checked={autostart} disabled={autostart_loading} on_click={handle_toggle_autostart} />
        </SettingRow>
        <SettingRow label={t("close_to_tray")} search_id="close_to_tray" sublabel={t("close_to_tray_hint")}>
          <Toggle checked={close_to_tray} disabled={autostart_loading} on_click={handle_toggle_close_to_tray} />
        </SettingRow>
        <SettingRow label={t("run_in_background")} search_id="run_in_background" sublabel={t("run_in_background_hint")}>
          <Toggle checked={service_mode} disabled={service_mode_loading} on_click={handle_toggle_service_mode} />
        </SettingRow>
        <SettingRow label={t("full_mail_history")} search_id="full_mail_history" sublabel={t("full_mail_history_hint")}>
          <Toggle checked={full_history} disabled={full_history_loading} on_click={handle_toggle_full_history} />
        </SettingRow>
        <SettingRow label={t("require_post_quantum")} search_id="require_post_quantum" sublabel={t("require_post_quantum_hint")}>
          <Toggle checked={require_post_quantum} disabled={service_mode_loading} on_click={handle_toggle_require_post_quantum} />
        </SettingRow>
      </SettingsGroup>

      <IdentitiesGroup />

      <BuiltinTagsGroup />

      <SettingsGroup title={t("section_email_client_setup")} icon={<EnvelopeIcon />} search_group="client_setup">
        {SETTINGS_SEARCH_CLIENTS.map((client) => (
          <ActionRow
            key={client}
            search_id={`setup_${client.toLowerCase().replace(/\s+/g, "_")}`}
            label={t("setup_with_client", { client })}
            on_click={() => set_setup_client(client)}
            icon={
              <svg className="w-[18px] h-[18px]" fill="none" stroke="currentColor" strokeWidth={1.5} viewBox="0 0 24 24">
                <rect x="2.25" y="5.25" width="19.5" height="13.5" rx="2" strokeLinecap="round" strokeLinejoin="round" />
                <path d="m3 6.75 9 6 9-6" strokeLinecap="round" strokeLinejoin="round" />
              </svg>
            }
          />
        ))}
      </SettingsGroup>

      <SettingsGroup title={t("section_support")} icon={<LifebuoyIcon />} search_group="support">
        <ActionRow
          search_id="help_center"
          label={t("help_center")}
          on_click={() => api.open_url(HELP_CENTER_URL)}
          icon={
            <svg className="w-[18px] h-[18px]" fill="none" stroke="currentColor" strokeWidth={1.5} viewBox="0 0 24 24">
              <path d="M9.879 7.519c1.171-1.025 3.071-1.025 4.242 0 1.172 1.025 1.172 2.687 0 3.712-.203.179-.43.326-.67.442-.745.361-1.45.999-1.45 1.827v.75M21 12a9 9 0 1 1-18 0 9 9 0 0 1 18 0Zm-9 5.25h.008v.008H12v-.008Z" strokeLinecap="round" strokeLinejoin="round" />
            </svg>
          }
        />
        <ActionRow
          search_id="report_bug"
          label={t("report_bug")}
          on_click={() => api.open_url(REPORT_BUG_URL)}
          icon={
            <svg className="w-[18px] h-[18px]" fill="none" stroke="currentColor" strokeWidth={1.5} viewBox="0 0 24 24">
              <path d="M12 9v3.75m-9.303 3.376c-.866 1.5.217 3.374 1.948 3.374h14.71c1.73 0 2.813-1.874 1.948-3.374L13.949 3.378c-.866-1.5-3.032-1.5-3.898 0L2.697 16.126ZM12 15.75h.007v.008H12v-.008Z" strokeLinecap="round" strokeLinejoin="round" />
            </svg>
          }
        />
      </SettingsGroup>

      <SettingsGroup title={t("section_port_config")} icon={<ServerStackIcon />} hint={t("port_config_hint")} search_group="ports">
        <SettingRow label={t("imap_port")} search_id="imap_port">
          <input
            type="text"
            inputMode="numeric"
            pattern="[0-9]*"
            value={imap_port}
            onChange={(e) => { const v = e.target.value.replace(/\D/g, ""); set_imap_port(v); set_ports_dirty(true); }}
            className="bridge_field w-20 h-8 px-2.5 text-[14px] text-txt-primary text-center font-mono"
          />
        </SettingRow>
        <SettingRow label={t("smtp_port")} search_id="smtp_port">
          <input
            type="text"
            inputMode="numeric"
            pattern="[0-9]*"
            value={smtp_port}
            onChange={(e) => { const v = e.target.value.replace(/\D/g, ""); set_smtp_port(v); set_ports_dirty(true); }}
            className="bridge_field w-20 h-8 px-2.5 text-[14px] text-txt-primary text-center font-mono"
          />
        </SettingRow>
        {ports_dirty && (
          <div className="flex justify-end px-[var(--aster-island-row-pad-x)] py-3">
            <Button variant="depth" size="sm" is_loading={saving_ports} onClick={handle_save_ports}>
              {t("save")}
            </Button>
          </div>
        )}
      </SettingsGroup>

      {outbox_items.length > 0 && (
        <SettingsGroup title={t("section_outbox")} icon={<PaperAirplaneIcon />} hint={t("auto_sync_note")} search_group="outbox">
          {outbox_items.map((item) => (
            <div key={item.id} className="flex items-start justify-between gap-3 px-[var(--aster-island-row-pad-x)] py-[var(--aster-island-row-pad-y)]">
              <div className="min-w-0 flex-1">
                <div className="text-[15px] text-txt-primary truncate">
                  {item.subject && item.subject.trim().length > 0 ? item.subject : t("no_subject")}
                </div>
                <div className="text-[13px] text-txt-muted truncate mt-0.5">
                  {t("outbox_to", { to: item.envelope_to || "-" })}
                </div>
                <div className="text-[13px] text-txt-muted mt-0.5">
                  {t("outbox_status", { status: item.status, count: item.attempts })}
                </div>
                {item.last_error && (
                  <div className="text-[13px] text-aster-danger mt-1 break-words">
                    {sanitize_error(item.last_error)}
                  </div>
                )}
              </div>
              <Button
                variant="outline"
                size="sm"
                disabled={!bridge_running || item.status === "sending"}
                is_loading={outbox_retrying_id === item.id}
                title={!bridge_running ? t("start_bridge_to_retry") : undefined}
                onClick={() => handle_outbox_retry(item.id)}
              >
                {t("retry_now")}
              </Button>
            </div>
          ))}
        </SettingsGroup>
      )}

      <SettingsGroup title={t("section_diagnostics")} icon={<WrenchScrewdriverIcon />} hint={t("bundle_hint")} search_group="diagnostics">
        <SettingRow label={t("diagnostics_logs_label")} search_id="diagnostics_logs" sublabel={t("diagnostics_logs_hint")}>
          <Button variant="secondary" size="sm" onClick={handle_toggle_logs}>
            {logs_open ? t("hide") : t("show")}
          </Button>
        </SettingRow>
        <SettingRow label={t("diagnostics_bundle_label")} search_id="diagnostics_bundle" sublabel={t("diagnostics_bundle_sub")}>
          <Button variant="secondary" size="sm" is_loading={copying_bundle} onClick={handle_copy_bundle}>
            <svg className={`w-3.5 h-3.5 ${copying_bundle ? "opacity-0" : ""}`} fill="none" stroke="currentColor" strokeWidth={2} viewBox="0 0 24 24">
              <rect height="13" rx="2" width="13" x="9" y="9" />
              <path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1" strokeLinecap="round" strokeLinejoin="round" />
            </svg>
            {t("copy")}
          </Button>
        </SettingRow>
        {logs_open && (
          <div className="px-[var(--aster-island-row-pad-x)] py-3">
            <div className="flex items-center justify-between mb-2">
              <span className="text-[13px] font-medium text-txt-secondary">{t("show_recent_logs")}</span>
              <Button variant="ghost" size="sm" is_loading={logs_loading} onClick={handle_refresh_logs}>
                {t("refresh")}
              </Button>
            </div>
            <div
              ref={log_container_ref}
              className="rounded-[var(--aster-radius-panel)] p-3 text-[11px] font-mono whitespace-pre overflow-auto bg-[var(--aster-field-bg)]"
              style={{ maxHeight: "240px", color: "var(--text-secondary)" }}
            >
              {logs_loading && log_lines.length === 0 ? t("loading") : null}
              {!logs_loading && log_lines.length === 0 ? t("no_log_entries") : null}
              {log_lines.map((line, idx) => (
                <div key={idx}>{line}</div>
              ))}
            </div>
          </div>
        )}
      </SettingsGroup>

      <SettingsGroup title={t("section_updates")} icon={<ArrowDownTrayIcon />} search_group="updates">
        {update_info && updates_supported() && (
          <div className="px-[var(--aster-island-row-pad-x)] py-3">
            <div className="rounded-[var(--aster-radius-item,12px)] bg-[var(--aster-field-bg)] p-3.5">
              <UpdateCard
                install={update_install_state}
                notes={update_info.notes}
                variant="inline"
                version={update_info.version}
                on_install={start_update_install}
              />
            </div>
          </div>
        )}
        <SettingRow label={t("updates_app_row")} search_id="updates" sublabel={app_version ? `${t("app_version")} ${app_version}` : undefined}>
          {updates_supported() && (
            <Button variant="outline" size="sm" disabled={update_installing} is_loading={update_checking} onClick={handle_check_updates}>
              {t("update_check_now")}
            </Button>
          )}
        </SettingRow>
      </SettingsGroup>

      <SettingsGroup title={t("section_advanced")} icon={<AdjustmentsHorizontalIcon />} search_group="advanced">
        {data_dir && (
          <ActionRow
            search_id="open_data_folder"
            label={t("open_data_folder")}
            sublabel={data_dir}
            on_click={() => api.open_data_directory()}
            icon={
              <svg className="w-[18px] h-[18px]" fill="none" stroke="currentColor" strokeWidth={1.5} viewBox="0 0 24 24">
                <path d="M2.25 12.75V12A2.25 2.25 0 0 1 4.5 9.75h15A2.25 2.25 0 0 1 21.75 12v.75m-8.69-6.44-2.12-2.12a1.5 1.5 0 0 0-1.061-.44H4.5A2.25 2.25 0 0 0 2.25 6v12a2.25 2.25 0 0 0 2.25 2.25h15A2.25 2.25 0 0 0 21.75 18V9a2.25 2.25 0 0 0-2.25-2.25h-5.379a1.5 1.5 0 0 1-1.06-.44Z" strokeLinecap="round" strokeLinejoin="round" />
              </svg>
            }
          />
        )}
        <SettingRow
          search_id="repair_cache"
          label={t("repair_cache")}
          sublabel={t("repair_cache_sub")}
          icon={
            <svg className="w-[18px] h-[18px]" fill="none" stroke="currentColor" strokeWidth={1.5} viewBox="0 0 24 24">
              <path d="M16.023 9.348h4.992v-.001M2.985 19.644v-4.992m0 0h4.992m-4.993 0 3.181 3.183a8.25 8.25 0 0 0 13.803-3.7M4.031 9.865a8.25 8.25 0 0 1 13.803-3.7l3.181 3.182m0-4.991v4.99" strokeLinecap="round" strokeLinejoin="round" />
            </svg>
          }
        >
          <Button variant="secondary" size="sm" is_loading={repairing} onClick={() => set_show_repair_modal(true)}>
            {t("repair")}
          </Button>
        </SettingRow>
        <SettingRow
          search_id="recipient_key"
          label={t("recipient_key")}
          sublabel={t("recipient_key_sub")}
          icon={
            <svg className="w-[18px] h-[18px]" fill="none" stroke="currentColor" strokeWidth={1.5} viewBox="0 0 24 24">
              <path d="M15.75 5.25a3 3 0 0 1 3 3m3 0a6 6 0 0 1-7.029 5.912c-.563-.097-1.159.026-1.563.43L10.5 17.25H8.25v2.25H6v2.25H2.25v-2.818c0-.597.237-1.17.659-1.591l6.499-6.499c.404-.404.527-1 .43-1.563A6 6 0 1 1 21.75 8.25Z" strokeLinecap="round" strokeLinejoin="round" />
            </svg>
          }
        >
          <Button variant="secondary" size="sm" onClick={() => set_show_recipient_key_modal(true)}>
            {t("recipient_key_accept")}
          </Button>
        </SettingRow>
        <SettingRow
          danger
          search_id="reset_bridge"
          label={t("reset_bridge")}
          sublabel={t("reset_bridge_sub")}
          icon={
            <svg className="w-[18px] h-[18px]" fill="none" stroke="currentColor" strokeWidth={1.5} viewBox="0 0 24 24">
              <path d="M14.74 9l-.346 9m-4.788 0L9.26 9m9.968-3.21c.342.052.682.107 1.022.166m-1.022-.165L18.16 19.673a2.25 2.25 0 0 1-2.244 2.077H8.084a2.25 2.25 0 0 1-2.244-2.077L4.772 5.79m14.456 0a48.108 48.108 0 0 0-3.478-.397m-12 .562c.34-.059.68-.114 1.022-.165m0 0a48.11 48.11 0 0 1 3.478-.397m7.5 0v-.916c0-1.18-.91-2.164-2.09-2.201a51.964 51.964 0 0 0-3.32 0c-1.18.037-2.09 1.022-2.09 2.201v.916m7.5 0a48.667 48.667 0 0 0-7.5 0" strokeLinecap="round" strokeLinejoin="round" />
            </svg>
          }
        >
          <Button variant="destructive" size="sm" onClick={() => set_show_reset_modal(true)}>
            {t("reset_bridge")}
          </Button>
        </SettingRow>
      </SettingsGroup>

      <Modal open={show_repair_modal} on_close={() => !repairing && set_show_repair_modal(false)}>
        <p className="text-base font-semibold text-txt-primary">{t("repair_cache_title")}</p>
        <ModalBody>{t("repair_cache_body")}</ModalBody>
        <ModalActions>
          <Button variant="ghost" size="md" disabled={repairing} onClick={() => set_show_repair_modal(false)}>{t("cancel")}</Button>
          <Button is_loading={repairing} variant="destructive" size="md" onClick={handle_repair}>{t("repair")}</Button>
        </ModalActions>
      </Modal>


      <Modal open={show_recipient_key_modal} on_close={() => !accepting_recipient_key && close_recipient_key_modal()}>
        <p className="text-base font-semibold text-txt-primary">{t("recipient_key_title")}</p>
        <ModalBody>{t("recipient_key_body")}</ModalBody>
        <input
          type="email"
          autoComplete="off"
          spellCheck={false}
          aria-label={t("recipient_key_address")}
          placeholder={t("recipient_key_placeholder")}
          value={recipient_key_address}
          onChange={(e) => {
            set_recipient_key_address(e.target.value);
            show_recipient_key_fingerprint(null, false);
          }}
          className="bridge_field w-full h-9 px-2.5 text-sm text-txt-primary"
        />
        {recipient_key_fingerprint && recipient_key_retired && (
          <p className="mt-3 text-sm text-aster-danger">
            {t("recipient_key_retired", { email: recipient_key_address.trim() })}
          </p>
        )}
        {recipient_key_fingerprint && (
          <div className="mt-3">
            {recipient_key_changed && (
              <p className="mb-2 text-sm text-aster-danger">{t("recipient_key_changed_again")}</p>
            )}
            <span className="text-xs font-medium text-txt-muted">{t("recipient_key_fingerprint")}</span>
            <code className="bridge_field mt-1 block text-sm font-mono text-txt-primary px-3 py-2 select-all break-all">
              {recipient_key_fingerprint}
            </code>
            <p className="mt-2 text-xs leading-relaxed text-txt-muted">{t("recipient_key_fingerprint_hint")}</p>
          </div>
        )}
        <ModalActions>
          <Button variant="ghost" size="md" disabled={accepting_recipient_key} onClick={close_recipient_key_modal}>{t("cancel")}</Button>
          {recipient_key_fingerprint ? (
            <Button is_loading={accepting_recipient_key} variant="depth" size="md" onClick={handle_accept_recipient_key}>{t("recipient_key_accept")}</Button>
          ) : (
            <Button is_loading={accepting_recipient_key} variant="depth" size="md" onClick={handle_check_recipient_key}>{t("recipient_key_check")}</Button>
          )}
        </ModalActions>
      </Modal>

      <Modal open={show_reset_modal} on_close={() => set_show_reset_modal(false)}>
        <p className="text-base font-semibold text-txt-primary">{t("reset_bridge_title")}</p>
        <ModalBody>{t("reset_bridge_body")}</ModalBody>
        <ModalActions>
          <Button variant="ghost" size="md" onClick={() => set_show_reset_modal(false)}>{t("cancel")}</Button>
          <Button is_loading={resetting} variant="destructive" size="md" onClick={handle_reset}>{t("reset")}</Button>
        </ModalActions>
      </Modal>

      <Modal open={!!setup_client} on_close={() => set_setup_client(null)} size="lg">
        <p className="text-base font-semibold text-txt-primary">{t("setup_with_client", { client: setup_display ?? "" })}</p>
        <div className="aster_modal_body space-y-5">
          {setup_display === "Thunderbird" && (
            <>
              <SetupStep n={1} title={t("tb_step1_title")}>
                <SetupNote>{t("tb_step1_desc")}</SetupNote>
                <SetupBox>
                  <SetupRow label={t("tb_field_full_name")} hint={t("tb_field_full_name_hint")} />
                  <SetupRow label={t("field_email_address")} value={email || "-"} />
                  <SetupRow label={t("tb_field_password")} hint={t("tb_field_password_hint")} />
                </SetupBox>
                <SetupNote>{t("tb_step1_note")}</SetupNote>
              </SetupStep>
              <SetupStep n={2} title={t("tb_step2_title")}>
                <SetupBox>
                  <SetupRow label={t("field_protocol")} value="IMAP" />
                  <SetupRow label={t("field_hostname")} value="127.0.0.1" />
                  <SetupRow label={t("field_port")} value={String(conn_info?.imap_port || 1143)} />
                  <SetupRow label={t("field_connection_security")} value={t("field_none")} mono={false} />
                  <SetupRow label={t("field_auth_method")} value={t("field_normal_password")} mono={false} />
                  <SetupRow label={t("field_username")} value={email || "-"} />
                </SetupBox>
              </SetupStep>
              <SetupStep n={3} title={t("tb_step3_title")}>
                <SetupBox>
                  <SetupRow label={t("field_hostname")} value="127.0.0.1" />
                  <SetupRow label={t("field_port")} value={String(conn_info?.smtp_port || 1025)} />
                  <SetupRow label={t("field_connection_security")} value={t("field_none")} mono={false} />
                  <SetupRow label={t("field_auth_method")} value={t("field_normal_password")} mono={false} />
                  <SetupRow label={t("field_username")} value={email || "-"} />
                </SetupBox>
              </SetupStep>
              <SetupStep n={4} title={t("tb_step4_title")}>
                <SetupNote>{t("tb_step4_desc")}</SetupNote>
              </SetupStep>
            </>
          )}
          {setup_display === "Outlook" && (
            <>
              <SetupStep n={1} title={t("ol_step1_title")}>
                <SetupNote>{t("ol_step1_desc")}</SetupNote>
              </SetupStep>
              <SetupStep n={2} title={t("ol_step2_title")}>
                <SetupNote>{t("ol_step2_desc")}</SetupNote>
              </SetupStep>
              <SetupStep n={3} title={t("ol_step3_title")}>
                <SetupBox>
                  <SetupGroupLabel>{t("ol_incoming_mail")}</SetupGroupLabel>
                  <SetupRow label={t("ol_field_server")} value="127.0.0.1" />
                  <SetupRow label={t("field_port")} value={String(conn_info?.imap_port || 1143)} />
                  <SetupRow label={t("ol_field_encryption")} value={t("field_none")} mono={false} />
                  <div className="h-px my-1" style={{ backgroundColor: "var(--aster-floating-divider)" }} />
                  <SetupGroupLabel>{t("ol_outgoing_mail")}</SetupGroupLabel>
                  <SetupRow label={t("ol_field_server")} value="127.0.0.1" />
                  <SetupRow label={t("field_port")} value={String(conn_info?.smtp_port || 1025)} />
                  <SetupRow label={t("ol_field_encryption")} value={t("field_none")} mono={false} />
                </SetupBox>
              </SetupStep>
              <SetupStep n={4} title={t("ol_step4_title")}>
                <SetupNote>{t("ol_step4_desc")}</SetupNote>
              </SetupStep>
            </>
          )}
          {setup_display === "Apple Mail" && (
            <>
              <SetupStep n={1} title={t("am_step1_title")}>
                <SetupNote>{t("am_step1_desc")}</SetupNote>
              </SetupStep>
              <SetupStep n={2} title={t("am_step2_title")}>
                <SetupBox>
                  <SetupRow label={t("am_field_name")} hint={t("am_field_name_hint")} />
                  <SetupRow label={t("field_email_address")} value={email || "-"} />
                  <SetupRow label={t("field_password")} hint={t("am_field_password_hint")} />
                </SetupBox>
                <SetupNote>{t("am_step2_note")}</SetupNote>
              </SetupStep>
              <SetupStep n={3} title={t("am_step3_title")}>
                <SetupNote>{t("am_step3_desc")}</SetupNote>
                <SetupBox>
                  <SetupGroupLabel>{t("am_incoming_server")}</SetupGroupLabel>
                  <SetupRow label={t("am_field_mail_server")} value="127.0.0.1" />
                  <SetupRow label={t("field_port")} value={String(conn_info?.imap_port || 1143)} />
                  <div className="h-px my-1" style={{ backgroundColor: "var(--aster-floating-divider)" }} />
                  <SetupGroupLabel>{t("am_outgoing_server")}</SetupGroupLabel>
                  <SetupRow label={t("am_field_mail_server")} value="127.0.0.1" />
                  <SetupRow label={t("field_port")} value={String(conn_info?.smtp_port || 1025)} />
                </SetupBox>
                <SetupNote>{t("am_step3_note")}</SetupNote>
              </SetupStep>
              {apple_mail_trust.visible && (
                <SetupStep n={4} title={t("am_step4_title")}>
                  <SetupNote>{t(apple_mail_trust.status?.trusted ? "am_step4_done" : "am_step4_desc")}</SetupNote>
                  <SetupBox>
                    <SetupGroupLabel>{t("am_incoming_server")}</SetupGroupLabel>
                    <SetupRow label={t("field_port")} value={String(conn_info?.imap_implicit_tls_port || 1993)} />
                    <div className="h-px my-1" style={{ backgroundColor: "var(--aster-floating-divider)" }} />
                    <SetupGroupLabel>{t("am_outgoing_server")}</SetupGroupLabel>
                    <SetupRow label={t("field_port")} value={String(conn_info?.smtp_implicit_tls_port || 1465)} />
                  </SetupBox>
                  {!apple_mail_trust.status?.trusted && (
                    <div>
                      <TlsTrustButton busy={apple_mail_trust.busy} on_trust={apple_mail_trust.trust} />
                    </div>
                  )}
                </SetupStep>
              )}
            </>
          )}
          {!(setup_display === "Apple Mail" && apple_mail_trust.visible) && (
          <div className="aster_island flex gap-3 items-start px-3.5 py-3">
            <svg className="w-[18px] h-[18px] text-txt-muted flex-shrink-0 mt-px" fill="none" stroke="currentColor" strokeWidth={1.6} viewBox="0 0 24 24">
              <path d="M9 12.75 11.25 15 15 9.75m-3-7.036A11.959 11.959 0 0 1 3.598 6 11.99 11.99 0 0 0 3 9.749c0 5.592 3.824 10.29 9 11.623 5.176-1.332 9-6.03 9-11.622 0-1.31-.21-2.571-.598-3.751h-.152c-3.196 0-6.1-1.249-8.25-3.285Z" strokeLinecap="round" strokeLinejoin="round" />
            </svg>
            <p className="text-[13px] leading-relaxed text-txt-tertiary">{t("setup_guide_no_encryption_note")}</p>
          </div>
          )}
        </div>
        <ModalActions>
          <Button variant="depth" size="md" onClick={() => set_setup_client(null)}>{t("done")}</Button>
        </ModalActions>
      </Modal>
    </div>
  );
}

function PlanGateFull({ on_retry }: { on_retry: () => void }) {
  const { t } = useTranslation();
  const [retrying, set_retrying] = useState(false);

  const handle_retry = async () => {
    set_retrying(true);
    try {
      await api.refresh_plan_info();
      try { await api.start_bridge(); } catch { /* ignore - load_state will show correct state */ }
    } catch {
      /* plan check failed - load_state will keep upgrade wall visible */
    } finally {
      set_retrying(false);
      on_retry();
    }
  };

  return (
    <div className="h-full flex flex-col items-center justify-center p-8 text-center gap-5">
      <svg width="28" height="28" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.75" strokeLinecap="round" strokeLinejoin="round" className="text-txt-muted">
        <rect x="3" y="11" width="18" height="11" rx="2" ry="2" />
        <path d="M7 11V7a5 5 0 0 1 10 0v4" />
      </svg>
      <div className="max-w-xs">
        <h2 className="text-base font-semibold text-txt-primary mb-2">{t("plan_gate_title")}</h2>
        <p className="text-sm text-txt-secondary leading-relaxed">{t("plan_gate_body")}</p>
      </div>
      <div className="flex flex-col gap-2 items-center">
        <UpgradeBtn size="md" onClick={() => api.open_url(UPGRADE_URL)}>
          {t("plan_gate_upgrade")}
        </UpgradeBtn>
        <button
          onClick={handle_retry}
          disabled={retrying}
          className="text-xs text-txt-muted hover:text-txt-secondary active:opacity-70 transition-colors disabled:opacity-50"
        >
          {retrying ? t("checking") : t("plan_gate_retry")}
        </button>
      </div>
    </div>
  );
}

function DashboardView({
  email, display_address, display_name, profile_picture, profile_color, plan_code, services, bridge_running, conn_info, passwords,
  on_toggle_bridge, on_generate_password, on_delete_password, on_sign_out, on_reset, on_retry_plan,
  has_bridge_access, plan_info_loaded, outbox_count, connected_since, sync_progress, is_online,
  import_progress, on_dismiss_import, port_conflict, on_use_alternate_ports,
  insecure_sign_in, on_dismiss_insecure_sign_in,
  unverified_recipient_keys, on_dismiss_unverified_recipient_keys,
}: {
  email: string | null; display_address: ResolvedDisplayAddress | null; display_name: string | null; profile_picture: string | null;
  profile_color: string | null; plan_code: string | null; services: BridgeServices; bridge_running: boolean; conn_info: ConnectionInfo | null;
  passwords: { id: string; label: string; created_at: string; last_used_at: number | null; last_client: string | null; use_count: number }[];
  on_toggle_bridge: () => void;
  on_generate_password: (label: string) => Promise<string | null>;
  on_delete_password: (id: string) => Promise<void>;
  on_sign_out: () => void;
  on_reset: () => Promise<void>;
  on_retry_plan: () => void;
  has_bridge_access: boolean;
  plan_info_loaded: boolean;
  outbox_count: number;
  connected_since: number | null;
  sync_progress: SyncProgress | null;
  is_online: boolean;
  import_progress: ImportProgress | null;
  on_dismiss_import: () => void;
  port_conflict: PortConflict | null;
  on_use_alternate_ports: () => Promise<void>;
  insecure_sign_in: InsecureSignIn | null;
  on_dismiss_insecure_sign_in: () => void;
  unverified_recipient_keys: number;
  on_dismiss_unverified_recipient_keys: () => void;
}) {
  const { t } = useTranslation();
  const show_upgrade_banner = plan_info_loaded && !has_bridge_access;
  const [active_tab, set_active_tab] = useState<Tab>("status");
  const tls_enabled = conn_info?.tls_enabled ?? false;
  const has_outbox = outbox_count > 0;
  const search_available = useMemo(
    () => ({ outbox: has_outbox, data_dir: true, tls: tls_enabled, bridge_access: !show_upgrade_banner }),
    [has_outbox, tls_enabled, show_upgrade_banner],
  );
  const password_search_entries = useMemo(() => app_password_entries(passwords), [passwords]);

  useEffect(() => {
    const handler = (e: KeyboardEvent) => {
      if (!(e.ctrlKey || e.metaKey)) return;
      if (e.key === "1") { e.preventDefault(); set_active_tab("status"); }
      else if (e.key === "2") { e.preventDefault(); set_active_tab("passwords"); }
      else if (e.key === "3") { e.preventDefault(); set_active_tab("settings"); }
    };
    const menu_handler = (e: Event) => {
      const action = (e as CustomEvent<string>).detail;
      if (action === "status" || action === "passwords" || action === "settings") set_active_tab(action);
      else if (action === "check_updates") set_active_tab("settings");
    };
    window.addEventListener("keydown", handler);
    window.addEventListener("aster_menu_action", menu_handler);
    return () => {
      window.removeEventListener("keydown", handler);
      window.removeEventListener("aster_menu_action", menu_handler);
    };
  }, []);

  return (
    <div className="h-dvh w-screen flex flex-col overflow-hidden" style={{ backgroundColor: "var(--bg-secondary)" }}>
      <TopBar
        email={email}
        display_address={display_address}
        display_name={display_name}
        profile_picture={profile_picture}
        profile_color={profile_color}
        plan_code={plan_code}
        on_sign_out={on_sign_out}
        search={<HeaderSearch available={search_available} extra_entries={password_search_entries} on_navigate={set_active_tab} />}
      />
      <div className="flex flex-1 min-h-0 overflow-hidden">
      <Sidebar
        active_tab={active_tab}
        on_tab_change={set_active_tab}
        outbox_count={outbox_count}
      />
      <div className="flex-1 px-2 pb-2 min-h-0 min-w-0 flex flex-col overflow-hidden">
        <SandboxBanner />
        {!is_online && (
          <div className="aster_island aster_island_tone_warning flex items-center gap-2 px-3 py-1.5 mb-1.5 text-[12px] font-medium text-txt-primary">
            <svg className="w-3.5 h-3.5 flex-shrink-0" style={{ color: "var(--color-warning)" }} fill="none" stroke="currentColor" strokeWidth={2} viewBox="0 0 24 24">
              <path d="M12 9v3.75m-9.303 3.376c-.866 1.5.217 3.374 1.948 3.374h14.71c1.73 0 2.813-1.874 1.948-3.374L13.949 3.378c-.866-1.5-3.032-1.5-3.898 0L2.697 16.126ZM12 15.75h.007v.008H12v-.008Z" strokeLinecap="round" strokeLinejoin="round" />
            </svg>
            {t("offline_banner")}
          </div>
        )}
        <div
          className="flex-1 w-full rounded-[var(--aster-island-radius)] overflow-hidden transition-colors duration-200"
          style={{ backgroundColor: "var(--bg-primary)" }}
        >
          <div className="h-full overflow-y-auto">
            <div className="mx-auto w-full max-w-5xl" data-search-root>
            {show_upgrade_banner && active_tab !== "settings" ? (
              <PlanGateFull on_retry={on_retry_plan} />
            ) : (
              <>
                {active_tab === "status" && (
                  <ConfigPanel email={email} display_name={display_name} profile_picture={profile_picture} profile_color={profile_color} conn_info={conn_info} bridge_running={bridge_running} services={services} passwords={passwords} on_toggle_bridge={on_toggle_bridge} connected_since={connected_since} sync_progress={sync_progress} import_progress={import_progress} on_dismiss_import={on_dismiss_import} port_conflict={port_conflict} on_use_alternate_ports={on_use_alternate_ports} insecure_sign_in={insecure_sign_in} on_dismiss_insecure_sign_in={on_dismiss_insecure_sign_in} unverified_recipient_keys={unverified_recipient_keys} on_dismiss_unverified_recipient_keys={on_dismiss_unverified_recipient_keys} />
                )}
                {active_tab === "passwords" && !plan_info_loaded && (
                  <div className="p-5 text-sm text-txt-muted text-center">{t("loading")}</div>
                )}
                {active_tab === "passwords" && plan_info_loaded && (
                  <PasswordsPanel passwords={passwords} on_generate_password={on_generate_password} on_delete_password={on_delete_password} />
                )}
                {active_tab === "settings" && (
                  <SettingsPanel on_reset={on_reset} conn_info={conn_info} email={email} bridge_running={bridge_running} />
                )}
              </>
            )}
            </div>
          </div>
        </div>
      </div>
      </div>
    </div>
  );
}

export function BridgeApp() {
  const sync_theme = use_theme();

  const [view, set_view] = useState<View>("loading");
  const [email, set_email] = useState<string | null>(null);
  const [display_address, set_display_address] = useState<ResolvedDisplayAddress | null>(null);
  const [display_address_refresh, set_display_address_refresh] = useState(0);
  const [display_name, set_display_name] = useState<string | null>(null);
  const [profile_picture, set_profile_picture] = useState<string | null>(null);
  const [profile_color, set_profile_color] = useState<string | null>(null);
  const [plan_code, set_plan_code] = useState<string | null>(null);
  const [services, set_services] = useState<BridgeServices>(api.NO_BRIDGE_SERVICES);
  const [bridge_running, set_bridge_running] = useState(false);
  const [conn_info, set_conn_info] = useState<ConnectionInfo | null>(null);
  const [passwords, set_passwords] = useState<{ id: string; label: string; created_at: string; last_used_at: number | null; last_client: string | null; use_count: number }[]>([]);
  const [was_enrolled, set_was_enrolled] = useState(false);
  const [has_bridge_access, set_has_bridge_access] = useState(false);
  const [plan_info_loaded, set_plan_info_loaded] = useState(false);
  const [port_conflict, set_port_conflict] = useState<PortConflict | null>(null);
  const [insecure_sign_in, set_insecure_sign_in] = useState<InsecureSignIn | null>(null);
  const dismissed_insecure_seq = useRef(0);
  const [unverified_recipient_keys, set_unverified_recipient_keys] = useState<string[]>([]);
  const dismissed_recipient_keys = useRef<ReadonlySet<string>>(new Set());
  const update_required_shown = useRef(false);
  const sign_in_again_shown = useRef(false);
  const was_guard_pending = useRef(false);
  const [guard_pending, set_guard_pending] = useState<GuardPending | null>(null);
  const [link_attention, set_link_attention] = useState<LinkAttention>(null);
  const last_linked = useRef(false);
  const link_requested = useRef(false);
  const [sign_in_ending, set_sign_in_ending] = useState<SignInEnding | null>(null);
  const [provision_label, set_provision_label] = useState<string | null>(null);
  const provision_display = use_frozen(provision_label);
  const [provision_armed, set_provision_armed] = useState(false);
  const [provision_result, set_provision_result] = useState<ProvisionBundle | null>(null);
  const provision_result_display = use_frozen(provision_result);
  const provision_busy = useRef(false);
  const [outbox_count, set_outbox_count] = useState(0);
  const [connected_since, set_connected_since] = useState<number | null>(null);
  const [sync_progress, set_sync_progress] = useState<SyncProgress | null>(null);
  const [history_progress, set_history_progress] = useState<HistoryProgress | null>(null);
  const [import_progress, set_import_progress] = useState<ImportProgress | null>(null);
  const import_dismissed = useRef<number | null>(null);
  const apply_import_progress = useCallback((p: ImportProgress | null) => {
    if (p && !p.active && import_dismissed.current === p.started_at_ms) return;
    set_import_progress(p);
  }, []);
  const handle_dismiss_insecure_sign_in = useCallback(() => {
    if (insecure_sign_in) {
      dismissed_insecure_seq.current = Math.max(dismissed_insecure_seq.current, insecure_sign_in.seq);
      api.dismiss_insecure_sign_in(insecure_sign_in.seq).catch(() => {});
    }
    set_insecure_sign_in(null);
  }, [insecure_sign_in]);
  const handle_dismiss_unverified_recipient_keys = useCallback(() => {
    dismissed_recipient_keys.current = new Set([...dismissed_recipient_keys.current, ...unverified_recipient_keys]);
    set_unverified_recipient_keys([]);
    api.dismiss_unverified_recipient_keys(unverified_recipient_keys).catch(() => {});
  }, [unverified_recipient_keys]);
  const handle_dismiss_import = useCallback(() => {
    set_import_progress(prev => {
      if (prev) import_dismissed.current = prev.started_at_ms;
      return null;
    });
  }, []);
  const sync_show_timer = useRef<ReturnType<typeof setTimeout> | null>(null);
  const sync_hide_timer = useRef<ReturnType<typeof setTimeout> | null>(null);
  const sync_visible = useRef(false);
  const latest_sync = useRef<SyncProgress | null>(null);
  const [is_online, set_is_online] = useState(() => typeof navigator !== "undefined" ? navigator.onLine : true);

  const load_state = useCallback(async () => {
    try {
      const [state, info] = await Promise.all([
        api.get_bridge_state(),
        api.get_connection_info(),
      ]);
      set_conn_info(info);
      if (state.update_required && !update_required_shown.current) {
        update_required_shown.current = true;
        show_toast(i18next.t("toast_bridge_update_required"), "error", 10000);
      } else if (!state.update_required) {
        update_required_shown.current = false;
      }
      if (state.sign_in_again && !sign_in_again_shown.current) {
        sign_in_again_shown.current = true;
        show_toast(i18next.t("guard_sign_in_again"), "warning", 10000);
      } else if (!state.sign_in_again) {
        sign_in_again_shown.current = false;
      }
      if (should_notify_activation(was_guard_pending.current, state.guard_pending !== null, state.enrolled)) {
        notify_native(i18next.t("guard_activated_title"), i18next.t("guard_activated"));
        show_toast(i18next.t("guard_activated"), "success", 6000);
      }
      was_guard_pending.current = state.guard_pending !== null;
      set_guard_pending(state.guard_pending);
      if (state.enrolled || state.guard_pending) {
        set_sign_in_ending(null);
        link_requested.current = false;
      }
      last_linked.current = state.linked;
      set_link_attention(state.link_attention);
      const next_view = choose_link_view(
        { enrolled: state.enrolled, guard_pending: state.guard_pending !== null, linked: state.linked },
        last_linked.current,
        link_requested.current,
      );
      if (next_view === "dashboard") {
        set_view("dashboard");
        set_email(state.email);
        set_display_name(state.display_name);
        set_profile_picture(state.profile_picture);
        set_profile_color(state.profile_color);
        set_bridge_running(state.running);
        set_services(state.services);
        set_plan_code(state.plan_code);
        set_passwords(state.passwords);
        set_has_bridge_access(state.has_bridge_access);
        set_plan_info_loaded(state.plan_info_loaded);
        set_port_conflict(state.port_conflict);
        set_insecure_sign_in(
          state.insecure_sign_in && state.insecure_sign_in.seq > dismissed_insecure_seq.current
            ? state.insecure_sign_in
            : null,
        );
        const key_notice = hide_dismissed_keys(state.unverified_recipient_keys, dismissed_recipient_keys.current);
        dismissed_recipient_keys.current = key_notice.dismissed;
        set_unverified_recipient_keys(key_notice.visible);
        apply_import_progress(state.import_progress);
        set_was_enrolled(true);
        sync_theme();
      } else {
        set_view(next_view);
      }
    } catch {
      set_view(choose_link_view(null, last_linked.current, link_requested.current));
    }
  }, [sync_theme, apply_import_progress]);

  useEffect(() => {
    const sub = listen_tauri("state_updated", () => { load_state(); });
    sub.ready.then(() => load_state());
    return sub.unlisten;
  }, [load_state]);

  useEffect(() => {
    const timer = setInterval(() => { load_state(); }, 60_000);
    return () => clearInterval(timer);
  }, [load_state]);

  useEffect(() => {
    set_connected_since(bridge_running ? Date.now() : null);
  }, [bridge_running]);

  useEffect(() => {
    const on_online = () => set_is_online(true);
    const on_offline = () => set_is_online(false);
    window.addEventListener("online", on_online);
    window.addEventListener("offline", on_offline);
    return () => {
      window.removeEventListener("online", on_online);
      window.removeEventListener("offline", on_offline);
    };
  }, []);

  useEffect(() => {
    const subs = [
      listen_tauri<SyncProgress>("sync_progress", (e) => {
        latest_sync.current = e.payload;
        if (sync_hide_timer.current) { clearTimeout(sync_hide_timer.current); sync_hide_timer.current = null; }
        if (sync_visible.current) {
          set_sync_progress(e.payload);
        } else if (!sync_show_timer.current) {
          sync_show_timer.current = setTimeout(() => {
            sync_show_timer.current = null;
            if (latest_sync.current) {
              sync_visible.current = true;
              set_sync_progress(latest_sync.current);
            }
          }, 350);
        }
      }),
      listen_tauri<{ failed: boolean }>("sync_done", (e) => {
        latest_sync.current = null;
        if (sync_show_timer.current) { clearTimeout(sync_show_timer.current); sync_show_timer.current = null; }
        if (!sync_visible.current) return;
        set_sync_progress(prev => prev ? { ...prev, done: prev.total } : null);
        if (sync_hide_timer.current) clearTimeout(sync_hide_timer.current);
        sync_hide_timer.current = setTimeout(() => {
          sync_hide_timer.current = null;
          sync_visible.current = false;
          set_sync_progress(null);
        }, e.payload.failed ? 0 : 1200);
      }),
      listen_tauri<HistoryProgress>("history_progress", (e) => {
        set_history_progress(e.payload.active ? e.payload : null);
      }),
      listen_tauri<ImportProgress>("import_progress", (e) => {
        apply_import_progress(e.payload);
      }),
      listen_tauri("bridge_access_revoked", async () => {
        try { await api.stop_bridge(); } catch { /* ignore */ }
        show_toast(i18next.t("toast_bridge_upgrade_required"), "error");
        await load_state();
      }),
    ];
    return () => { subs.forEach((sub) => sub.unlisten()); };
  }, [load_state, apply_import_progress]);

  useEffect(() => {
    if (!bridge_running) { set_outbox_count(0); return; }
    const fetch_outbox = async () => {
      try { set_outbox_count(await api.outbox_count()); } catch { set_outbox_count(0); }
    };
    fetch_outbox();
    const timer = setInterval(fetch_outbox, 30_000);
    return () => clearInterval(timer);
  }, [bridge_running]);

  useEffect(() => {
    if (!bridge_running) return;
    const timer = setInterval(async () => {
      try { await api.trigger_sync(); } catch { /* ignore */ }
    }, 5 * 60_000);
    return () => clearInterval(timer);
  }, [bridge_running]);

  const handle_enrolled = useCallback(async () => {
    try {
      await api.start_bridge();
      show_toast(i18next.t("toast_bridge_connected"), "success");
    } catch (e) {
      if (typeof e === "string" && e.includes("bridge_access_required")) {
        show_toast(i18next.t("toast_bridge_upgrade_required"), "error");
      }
    }
    await load_state();
  }, [load_state]);

  const handle_toggle_bridge = async () => {
    if (!has_bridge_access && !bridge_running) {
      show_toast(i18next.t("toast_bridge_upgrade_required"), "error");
      return;
    }
    try {
      if (bridge_running) {
        await api.stop_bridge();
        show_toast(i18next.t("toast_bridge_disconnected"), "success");
      } else {
        await api.start_bridge();
        show_toast(i18next.t("toast_bridge_connected"), "success");
      }
      await load_state();
    } catch (e) {
      if (typeof e === "string" && e.includes("bridge_access_required")) {
        show_toast(i18next.t("toast_bridge_upgrade_required"), "error");
      } else if (e === "port_unavailable") {
        show_toast(i18next.t("toast_port_conflict"), "error");
        await load_state();
      } else {
        show_toast(i18next.t("toast_bridge_status_failed"), "error");
      }
    }
  };

  const handle_use_alternate_ports = async () => {
    try {
      await api.use_alternate_ports();
      const info = await api.get_connection_info();
      show_toast(i18next.t("toast_ports_moved", { imap: info.imap_port, smtp: info.smtp_port }), "success");
    } catch (e) {
      show_toast(i18next.t(e === "port_unavailable" ? "toast_port_conflict" : "toast_ports_move_failed"), "error");
    }
    await load_state();
  };

  const toggle_ref = useRef(handle_toggle_bridge);
  toggle_ref.current = handle_toggle_bridge;

  useEffect(() => {
    const sub = listen_tauri<string>("menu_action", async (event) => {
      const action = event.payload;
      if (action === "toggle_bridge") { await toggle_ref.current(); return; }
      if (action === "sync_now") {
        try { await api.trigger_sync(); show_toast(i18next.t("toast_sync_started"), "success"); } catch { /* bridge not running */ }
        return;
      }
      window.dispatchEvent(new CustomEvent("aster_menu_action", { detail: action }));
    });
    return sub.unlisten;
  }, []);

  const handle_generate_password = async (label: string): Promise<string | null> => {
    try {
      const password = await api.generate_app_password(label);
      show_toast(i18next.t("toast_password_created"), "success");
      await load_state();
      return password;
    } catch {
      show_toast(i18next.t("toast_password_create_failed"), "error");
      return null;
    }
  };

  const handle_delete_password = async (id: string): Promise<void> => {
    try {
      await api.delete_app_password(id);
      show_toast(i18next.t("toast_password_deleted"), "success");
      await load_state();
    } catch {
      show_toast(i18next.t("toast_password_delete_failed"), "error");
    }
  };

  const is_dashboard = view === "dashboard";

  const identity_cache = useRef<{ email: string; identities: DisplayAddressIdentity[]; fetched_at: number } | null>(null);
  const refetched_sender_ids = useRef<Set<string>>(new Set());
  const last_display_refresh = useRef<number | null>(null);

  useEffect(() => {
    if (!email || !is_dashboard) {
      set_display_address(null);
      return;
    }
    if (
      identity_cache.current?.email !== email ||
      !identity_cache_fresh(identity_cache.current.fetched_at, Date.now())
    ) {
      identity_cache.current = null;
      refetched_sender_ids.current = new Set();
    }
    let cancelled = false;
    last_display_refresh.current = Date.now();
    (async () => {
      const preference = await api.get_display_address();
      const cached = identity_cache.current?.identities ?? null;
      let identities = cached;
      if (needs_identity_refresh(preference, cached, refetched_sender_ids.current)) {
        if (cached && preference.display_sender_id) {
          refetched_sender_ids.current.add(preference.display_sender_id.toLowerCase());
        }
        identities = await api.list_send_identities();
        if (!cancelled) identity_cache.current = { email, identities, fetched_at: Date.now() };
      }
      if (!cancelled) set_display_address(resolve_display_address(email, preference, identities ?? []));
    })().catch(() => {
      if (!cancelled) set_display_address((prev) => (prev?.signs_in_as === email ? prev : null));
    });
    return () => { cancelled = true; };
  }, [email, is_dashboard, plan_code, display_address_refresh]);

  useEffect(() => {
    const on_focus = () => {
      if (focus_refresh_due(last_display_refresh.current, Date.now())) {
        set_display_address_refresh((n) => n + 1);
      }
    };
    window.addEventListener("focus", on_focus);
    return () => window.removeEventListener("focus", on_focus);
  }, []);

  const force_link_device = useCallback(() => {
    link_requested.current = true;
    set_view("setup");
    set_email(null);
    set_display_address(null);
    set_display_name(null);
    set_profile_picture(null);
    set_profile_color(null);
    set_bridge_running(false);
    set_services(api.NO_BRIDGE_SERVICES);
    set_plan_code(null);
    set_passwords([]);
    set_was_enrolled(false);
    set_has_bridge_access(false);
    set_plan_info_loaded(false);
  }, []);

  useEffect(() => {
    const sub = listen_tauri<string>("sign_in_ended", async (event) => {
      if (event.payload !== "denied" && event.payload !== "expired") return;
      const { getCurrentWindow } = await import("@tauri-apps/api/window");
      await getCurrentWindow().show().catch(() => {});
      was_guard_pending.current = false;
      set_guard_pending(null);
      set_sign_in_ending(event.payload);
      force_link_device();
    });
    return sub.unlisten;
  }, [force_link_device]);

  useEffect(() => {
    const sub = listen_tauri("session_expired", async () => {
      const { getCurrentWindow } = await import("@tauri-apps/api/window");
      await getCurrentWindow().show();
      force_link_device();
    });
    return sub.unlisten;
  }, [force_link_device]);

  const handle_sign_out = async () => {
    invalidate_preferences_sync();
    let data_cleared = true;
    try { await api.sign_out(); } catch { data_cleared = false; }
    clear_cached_preferences();
    apply_preferences(default_resolved_preferences());
    if (data_cleared) {
      show_toast(i18next.t("toast_signed_out"), "success");
    } else {
      show_toast(i18next.t("toast_signed_out_data_kept"), "error");
    }
    force_link_device();
  };

  const handle_reset = async () => {
    invalidate_preferences_sync();
    await api.reset_bridge_data();
    try { await api.sign_out(); } catch { /* ignore */ }
    clear_cached_preferences();
    apply_preferences(default_resolved_preferences());
    force_link_device();
  };


  useEffect(() => {
    const apply_deep_link = (payload: string) => {
      const label = parse_provision_link(payload, i18next.t("provision_default_label"));
      if (label === null) return;
      if (provision_busy.current) return;
      provision_busy.current = true;
      set_provision_label(label);
    };
    const sub = listen_tauri<string>("deep_link", (event) => {
      apply_deep_link(event.payload);
    });
    sub.ready.then(async () => {
      const pending = await api.take_pending_deep_link().catch(() => null);
      if (pending) apply_deep_link(pending);
    });
    return sub.unlisten;
  }, []);

  useEffect(() => {
    set_provision_armed(false);
    if (!provision_label) return;
    const timer = window.setTimeout(() => set_provision_armed(true), PROVISION_ARM_DELAY_MS);
    return () => window.clearTimeout(timer);
  }, [provision_label]);

  const cancel_provision = () => {
    set_provision_label(null);
    provision_busy.current = false;
  };

  const close_provision_result = () => {
    set_provision_result(null);
    provision_busy.current = false;
  };

  useEffect(() => {
    if (!provision_result) return;
    const timer = window.setTimeout(close_provision_result, PROVISION_RESULT_TTL_MS);
    return () => window.clearTimeout(timer);
  }, [provision_result]);

  const handle_provision_confirm = async () => {
    if (!provision_label || !provision_armed) return;
    const label = provision_label;
    set_provision_label(null);
    try {
      set_provision_result(await request_provision_bundle(label, api));
    } catch {
      provision_busy.current = false;
      show_toast(i18next.t("toast_provision_failed"), "error");
    }
  };

  const handle_back_to_dashboard = async () => {
    if (was_enrolled) {
      set_view("dashboard");
      return;
    }
    link_requested.current = false;
    set_view("reconnecting");
    try { await api.retry_restore(); } catch { show_toast(i18next.t("link_attention_title"), "error"); }
    await load_state();
  };

  const handle_cancel_activation = async () => {
    try { await api.sign_out(); } catch { show_toast(i18next.t("toast_signed_out_data_kept"), "error"); }
    was_guard_pending.current = false;
    set_guard_pending(null);
    force_link_device();
  };

  if (view === "loading") {
    return (
      <>
        <div className="fixed inset-0 flex items-center justify-center" style={{ backgroundColor: "var(--bg-secondary)" }}>
          <Spinner class_name="w-6 h-6 text-txt-muted" />
        </div>
        <ToastContainer />
      </>
    );
  }

  if (view === "guard_pending") {
    return (
      <>
        <GuardPendingPanel activates_at={guard_pending?.activates_at ?? null} on_cancel={handle_cancel_activation} />
        <ToastContainer />
      </>
    );
  }

  if (view === "reconnecting") {
    return (
      <>
        <ReconnectingPanel
          attention={link_attention}
          busy_indicator={<Spinner class_name="w-6 h-6 text-txt-muted" />}
          on_retry={async () => {
            try { await api.retry_restore(); } catch { show_toast(i18next.t("link_attention_title"), "error"); }
            await load_state();
          }}
          on_link_again={force_link_device}
        />
        <ToastContainer />
      </>
    );
  }

  if (view === "setup") {
    return (
      <>
        <SetupView key={sign_in_ending ?? "setup"} initial_state={sign_in_ending ?? undefined} on_enrolled={handle_enrolled} on_activation_pending={load_state} can_go_back={was_enrolled || last_linked.current} on_back={handle_back_to_dashboard} />
        <ToastContainer />
      </>
    );
  }

  return (
    <>
      <DashboardView
        email={email} display_address={display_address} display_name={display_name} profile_picture={profile_picture}
        profile_color={profile_color} plan_code={plan_code} services={services} bridge_running={bridge_running} conn_info={conn_info}
        passwords={passwords} on_toggle_bridge={handle_toggle_bridge}
        on_generate_password={handle_generate_password} on_delete_password={handle_delete_password}
        on_sign_out={handle_sign_out} on_reset={handle_reset} on_retry_plan={load_state}
        has_bridge_access={has_bridge_access}
        plan_info_loaded={plan_info_loaded} outbox_count={outbox_count}
        connected_since={connected_since} sync_progress={sync_progress ?? history_as_sync_progress(history_progress)} is_online={is_online}
        import_progress={import_progress} on_dismiss_import={handle_dismiss_import}
        port_conflict={port_conflict} on_use_alternate_ports={handle_use_alternate_ports}
        insecure_sign_in={insecure_sign_in} on_dismiss_insecure_sign_in={handle_dismiss_insecure_sign_in}
        unverified_recipient_keys={unverified_recipient_keys.length} on_dismiss_unverified_recipient_keys={handle_dismiss_unverified_recipient_keys}
      />
      <Modal open={!!provision_label} on_close={cancel_provision}>
        <p className="text-base font-semibold text-txt-primary">{i18next.t("provision_title")}</p>
        <ModalBody>{i18next.t("provision_confirm", { label: provision_display ?? "" })}</ModalBody>
        <ModalActions>
          <Button variant="ghost" size="md" onClick={cancel_provision}>{i18next.t("cancel")}</Button>
          <Button variant="depth" size="md" disabled={!provision_armed} onClick={handle_provision_confirm}>{i18next.t("provision_allow")}</Button>
        </ModalActions>
      </Modal>
      <Modal open={!!provision_result} on_close={close_provision_result}>
        <p className="text-base font-semibold text-txt-primary">{i18next.t("provision_result_title", { label: provision_result_display?.label ?? "" })}</p>
        <ModalBody>{i18next.t("provision_result_hint")}</ModalBody>
        {provision_result_display && <ProvisionSettingsRows settings={provision_result_display} />}
        <ModalActions>
          <Button variant="depth" size="md" onClick={close_provision_result}>{i18next.t("done")}</Button>
        </ModalActions>
      </Modal>
      <UpdateBanner />
      <ToastContainer />
    </>
  );
}
