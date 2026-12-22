// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Aster Communications Inc.

import { useCallback, useEffect, useId, useMemo, useRef, useState, type KeyboardEvent as ReactKeyboardEvent } from "react";
import { useTranslation } from "react-i18next";
import { MagnifyingGlassIcon, XMarkIcon } from "@heroicons/react/24/outline";

import {
  available_settings_entries,
  is_search_shortcut,
  is_searchable_query,
  next_active_index,
  prepare_settings_index,
  rank_settings,
  search_result_context,
  type SettingsSearchEntry,
  type SettingsSearchGroup,
  type SettingsSearchHit,
  type SettingsSearchRequirement,
  type SettingsSearchTab,
} from "@/lib/settings_search";

const HIGHLIGHT_CLASS = "settings_search_highlight";
const HIGHLIGHT_MS = 2400;
const FIND_FRAMES = 40;

function is_editable_target(target: EventTarget | null): boolean {
  if (!(target instanceof HTMLElement)) return false;
  if (target.isContentEditable) return true;
  const tag = target.tagName;
  return tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT";
}

function is_apple_platform(): boolean {
  if (typeof navigator === "undefined") return false;
  return /Mac|iPhone|iPad/i.test(navigator.platform || navigator.userAgent);
}

function prefers_reduced_motion(): boolean {
  return document.documentElement.classList.contains("reduce-motion")
    || (typeof window.matchMedia === "function" && window.matchMedia("(prefers-reduced-motion: reduce)").matches);
}

export function find_setting_element(root: ParentNode, hit: SettingsSearchHit): HTMLElement | null {
  return root.querySelector<HTMLElement>(`[data-search-id="${hit.entry.id}"]`)
    ?? root.querySelector<HTMLElement>(`[data-search-group="${hit.entry.group}"]`);
}

export function reveal_setting(element: HTMLElement, reduce_motion: boolean) {
  element.scrollIntoView({ behavior: reduce_motion ? "auto" : "smooth", block: "center" });
  element.classList.remove(HIGHLIGHT_CLASS);
  void element.offsetWidth;
  element.classList.add(HIGHLIGHT_CLASS);
  window.setTimeout(() => element.classList.remove(HIGHLIGHT_CLASS), HIGHLIGHT_MS);
}

function reveal_when_ready(hit: SettingsSearchHit, frames_left: number) {
  const root = document.querySelector<HTMLElement>("[data-search-root]") ?? document;
  const element = find_setting_element(root, hit);
  if (element) {
    reveal_setting(element, prefers_reduced_motion());
    return;
  }
  if (frames_left > 0) window.requestAnimationFrame(() => reveal_when_ready(hit, frames_left - 1));
}

export function HeaderSearch({
  available,
  extra_entries,
  on_navigate,
}: {
  available: Record<SettingsSearchRequirement, boolean>;
  extra_entries: SettingsSearchEntry[];
  on_navigate: (tab: SettingsSearchTab, group: SettingsSearchGroup) => void;
}) {
  const { t, i18n } = useTranslation();
  const [query, set_query] = useState("");
  const [panel_open, set_open] = useState(false);
  const [active, set_active] = useState(-1);
  const input_ref = useRef<HTMLInputElement>(null);
  const list_id = useId();
  const status_id = useId();
  const modifier = is_apple_platform() ? "⌘" : "Ctrl";

  const translate = useCallback(
    (key: string, params?: Record<string, string>) => String(i18n.t(key, params)),
    [i18n, i18n.language],
  );

  const index = useMemo(
    () => prepare_settings_index(available_settings_entries(available, extra_entries), translate),
    [available, extra_entries, translate],
  );

  const has_query = is_searchable_query(query);
  const hits = useMemo(() => rank_settings(index, query), [index, query]);

  useEffect(() => {
    set_active(hits.length > 0 ? 0 : -1);
  }, [hits]);

  useEffect(() => {
    const handler = (event: KeyboardEvent) => {
      if (event.defaultPrevented) return;
      if (!is_search_shortcut(event, is_editable_target(event.target))) return;
      if (document.querySelector("[role='dialog']")) return;
      event.preventDefault();
      input_ref.current?.focus();
      input_ref.current?.select();
    };
    window.addEventListener("keydown", handler);
    return () => window.removeEventListener("keydown", handler);
  }, []);

  const choose = useCallback((hit: SettingsSearchHit) => {
    set_query("");
    set_open(false);
    input_ref.current?.blur();
    on_navigate(hit.tab, hit.entry.group);
    window.requestAnimationFrame(() => reveal_when_ready(hit, FIND_FRAMES));
  }, [on_navigate]);

  const handle_key_down = (event: ReactKeyboardEvent<HTMLInputElement>) => {
    if (event.key === "Escape") {
      event.preventDefault();
      if (query) set_query("");
      else input_ref.current?.blur();
      return;
    }
    if (event.key === "Enter") {
      event.preventDefault();
      const hit = hits[active >= 0 ? active : 0];
      if (hit) choose(hit);
      return;
    }
    if (event.key === "ArrowDown" || event.key === "ArrowUp") {
      event.preventDefault();
      set_open(true);
      set_active((current) => next_active_index(current, hits.length, event.key));
    }
  };

  const active_id = panel_open && has_query && active >= 0 && hits[active] ? `${list_id}-${hits[active].entry.id}` : undefined;

  return (
    <div className="relative w-full min-w-0 max-w-[620px] select-text" data-header-search="root">
      <div className={`flex items-center gap-2 h-10 ps-4 pe-1.5 aster_search_field transition-colors ${panel_open ? "aster_search_open shadow-lg rounded-t-[22px]" : "rounded-full"}`}>
        <MagnifyingGlassIcon aria-hidden="true" className="w-5 h-5 flex-shrink-0 text-[var(--text-secondary)]" />
        <input
          ref={input_ref}
          aria-activedescendant={active_id}
          aria-autocomplete="list"
          aria-controls={panel_open && has_query ? list_id : undefined}
          aria-describedby={status_id}
          aria-expanded={panel_open && has_query && hits.length > 0}
          aria-label={t("settings_search_label")}
          autoComplete="off"
          className={`flex-1 min-w-0 bg-transparent border-0 ring-0 outline-none focus:outline-none focus:ring-0 text-sm ${panel_open ? "text-[var(--text-secondary)] placeholder:text-[var(--text-muted)]" : "text-txt-primary placeholder:text-[var(--text-secondary)]"}`}
          data-header-search="input"
          placeholder={t("settings_search_placeholder")}
          role="combobox"
          spellCheck={false}
          type="text"
          value={query}
          onBlur={() => set_open(false)}
          onChange={(event) => { set_query(event.target.value); set_open(true); }}
          onFocus={() => set_open(true)}
          onKeyDown={handle_key_down}
        />
        {(query || panel_open) && (
          <button
            aria-label={query ? t("settings_search_clear") : t("settings_search_close")}
            className="press_scale flex-shrink-0 p-1.5 rounded-full text-[var(--text-secondary)] hover:bg-[var(--bg-hover)] hover:text-txt-primary transition-colors"
            type="button"
            onClick={() => {
              if (query) {
                set_query("");
                input_ref.current?.focus();
              } else {
                input_ref.current?.blur();
              }
            }}
            onMouseDown={(event) => event.preventDefault()}
          >
            <XMarkIcon className="w-5 h-5" />
          </button>
        )}
      </div>

      <p className="sr-only" id={status_id} aria-live="polite">
        {panel_open && has_query
          ? (hits.length === 1 ? t("settings_search_results_one") : t("settings_search_results", { count: hits.length }))
          : t("settings_search_shortcut_hint", { modifier })}
      </p>

      {panel_open && (
        <div
          className="aster_search_open aster_search_open_panel absolute inset-x-0 top-full z-50 rounded-b-[22px] overflow-hidden"
          data-header-search="panel"
          onMouseDown={(event) => event.preventDefault()}
        >
          {!has_query ? (
            <div className="px-6 py-8 flex flex-col items-center justify-center text-center" data-header-search="hint">
              <MagnifyingGlassIcon aria-hidden="true" className="w-8 h-8 mb-2 text-[var(--text-muted)]" />
              <p className="text-sm text-[var(--text-muted)]">{t("settings_search_hint")}</p>
            </div>
          ) : hits.length > 0 ? (
            <ul
              aria-label={t("settings_search_label")}
              className="py-1.5 max-h-[420px] overflow-y-auto"
              id={list_id}
              role="listbox"
            >
              {hits.map((hit, position) => (
                <li
                  key={hit.entry.id}
                  aria-selected={position === active}
                  className={`press_layer flex items-center gap-3 mx-1.5 px-3 py-2 rounded-xl cursor-pointer transition-colors ${position === active ? "bg-[var(--bg-hover)]" : ""}`}
                  data-search-result={hit.entry.id}
                  id={`${list_id}-${hit.entry.id}`}
                  role="option"
                  onClick={() => choose(hit)}
                  onMouseEnter={() => set_active(position)}
                >
                  <MagnifyingGlassIcon aria-hidden="true" className="w-4 h-4 flex-shrink-0 text-txt-muted" />
                  <span className="min-w-0 flex-1 truncate text-[14px] text-txt-primary">{hit.label}</span>
                  <span className="flex-shrink-0 text-[12px] text-txt-muted">{search_result_context(hit, translate)}</span>
                </li>
              ))}
            </ul>
          ) : (
            <div className="px-6 py-6 text-center" data-header-search="empty">
              <p className="text-sm text-txt-primary">{t("settings_search_empty_title", { query: query.trim() })}</p>
              <p className="mt-1 text-[13px] text-txt-muted">{t("settings_search_empty_body")}</p>
            </div>
          )}
        </div>
      )}
    </div>
  );
}
