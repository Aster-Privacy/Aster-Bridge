// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Aster Communications Inc.

import type { AiAbility, AiAppsOverview, AiEvent, AiMode, AiProblem, AiRequest, KnownAiApp } from "@/api";
import type { SettingsSearchGroup } from "@/lib/settings_search";

export type AiAppsPage = "apps" | "activity" | "blocked";

export const MODES: readonly AiMode[] = ["read_only", "ask", "automatic"];

export const ABILITIES: readonly AiAbility[] = ["read", "write", "organize", "attachments", "people", "rules"];

const ACTIONS: ReadonlySet<string> = new Set([
  "list_folders", "search_mail", "read_message", "read_conversation", "save_draft", "send_mail", "move_mail",
  "label_mail", "mark_mail", "trash_mail", "delete_forever", "read_attachment", "save_attachment", "read_contacts",
  "change_contact", "delete_contact", "read_calendar", "change_event", "trash_event", "change_task", "trash_task", "read_rules", "change_rule", "delete_rule", "read_aliases",
  "change_alias", "delete_alias",
  "change_folder", "delete_folder", "change_label", "report_spam", "not_spam", "block_sender", "unblock_sender", "unsubscribe", "whats_new",
  "schedule_mail", "list_scheduled", "cancel_scheduled",
  "read_vacation", "set_vacation", "stop_vacation",
]);

const OUTCOMES: ReadonlySet<string> = new Set([
  "approved", "declined", "expired", "read_only", "ability_off", "blocked", "stopped",
]);

export const mode_key = (mode: AiMode) => `ai_mode_${mode}`;

export const mode_line_key = (mode: AiMode) => `ai_mode_${mode}_line`;

export const ability_key = (ability: AiAbility) => `ai_ability_${ability}`;

export const action_key = (action: string, outcome: string) => {
  const happened = outcome === "done" || outcome === "approved";
  return `ai_${happened ? "action" : "attempt"}_${ACTIONS.has(action) ? action : "other"}`;
};

export function outcome_key(outcome: string): string | null {
  if (outcome === "done") return null;
  return `ai_outcome_${OUTCOMES.has(outcome) ? outcome : "failed"}`;
}

export function answered_key(event: AiEvent): string | null {
  if (event.answered_in === "ai_app") return "ai_answered_in_app";
  return event.answered_in === "bridge" ? "ai_answered_in_bridge" : null;
}

export function apps_to_connect(known: KnownAiApp[], overview: AiAppsOverview): KnownAiApp[] {
  const connected = new Set(overview.apps.filter((app) => app.set_up !== false).map((app) => app.name.toLowerCase()));
  const open = known.filter((app) => !connected.has(app.name.toLowerCase()));
  return [...open.filter((app) => app.found), ...open.filter((app) => !app.found)];
}

const plain_name = (name: string) => name.toLowerCase().replace(/[^\p{L}\p{N}]/gu, "");

export function real_name(typed: string, known: KnownAiApp[]): string {
  const wanted = plain_name(typed);
  const match = wanted === "" ? undefined : known.find((app) => [app.id, app.name, ...app.also].some((name) => plain_name(name) === wanted));
  return match?.name ?? typed.trim();
}

export interface AppLogo {
  src: string;
  one_color: boolean;
}

const LOGOS: ReadonlyMap<string, AppLogo> = new Map([
  ["claude", { src: "/ai_apps/claude.svg", one_color: false }],
  ["claudecode", { src: "/ai_apps/claude_code.svg", one_color: false }],
  ["chatgptandcodex", { src: "/ai_apps/openai.svg", one_color: true }],
  ["cursor", { src: "/ai_apps/cursor.svg", one_color: true }],
  ["visualstudiocode", { src: "/ai_apps/vscode.svg", one_color: false }],
  ["grokbuild", { src: "/ai_apps/grok.svg", one_color: true }],
  ["geminicli", { src: "/ai_apps/gemini.svg", one_color: false }],
]);

export const app_logo = (name: string): AppLogo | null => LOGOS.get(plain_name(name)) ?? null;

export const is_looser = (current: AiMode, wanted: AiMode) => MODES.indexOf(wanted) > MODES.indexOf(current);

export function mode_to_offer(name: string, apps: AiAppsOverview["apps"]): AiMode {
  const wanted = name.trim().toLowerCase();
  return apps.find((app) => app.name.toLowerCase() === wanted)?.mode ?? "ask";
}

export function ability_change(ability: AiAbility, on: boolean): { on: AiAbility[] } | { off: AiAbility[] } {
  return on ? { on: [ability] } : { off: [ability] };
}

export function activity_answer(answer: { events: AiEvent[] } | AiProblem | undefined): AiEvent[] | null {
  return answer === undefined || is_problem(answer) ? null : [...answer.events].reverse();
}

export function allowed_people_key(mode: AiMode): string {
  return mode === "automatic" ? "ai_always_allowed_automatic" : "ai_always_allowed_hint";
}

export function next_misses(misses: number, refreshed: boolean): number {
  return refreshed ? 0 : misses + 1;
}

export function unreachable_key({ on, running, door_failed }: { on: boolean; running: boolean; door_failed?: boolean }): string | null {
  if (!on) return "ai_all_off";
  if (door_failed) return "ai_cant_connect";
  return running ? null : "ai_not_running";
}

export function request_inbox<T = AiRequest[]>() {
  let latest = 0;
  return {
    event(waiting: T): T {
      latest += 1;
      return waiting;
    },
    refresh_started(): (waiting: T) => T | null {
      latest += 1;
      const started = latest;
      return (waiting) => (started === latest ? waiting : null);
    },
  };
}

export function sentence_part(title: string): string {
  return `${title.charAt(0).toLowerCase()}${title.slice(1)}`;
}

export function next_request(
  waiting: AiRequest[],
  later: ReadonlySet<string>,
  opened: ReadonlySet<string> = new Set(),
): AiRequest | null {
  const asks_here = (request: AiRequest) => !request.in_app || opened.has(request.id);
  return waiting.find((request) => asks_here(request) && !later.has(request.id)) ?? null;
}

export function seconds_left(request: AiRequest, received_at: number, now: number): number {
  const passed = Math.floor((now - received_at) / 1000);
  return Math.min(request.seconds_left, Math.max(0, request.seconds_left - passed));
}

export function items_label(event: AiEvent): { key: string; params: { total: number } } | null {
  if (event.action !== "search_mail" && event.items < 2) return null;
  return { key: event.items === 1 ? "ai_items_one" : "ai_items_many", params: { total: event.items } };
}

export function ai_apps_page(group: SettingsSearchGroup): AiAppsPage {
  if (group === "ai_activity") return "activity";
  if (group === "ai_blocked") return "blocked";
  return "apps";
}

export function people_label(people: string[]): { key: string; params: Record<string, string | number> } | null {
  if (people.length === 0) return null;
  if (people.length === 1) return { key: "ai_always_allow_one", params: { person: people[0] } };
  return { key: "ai_always_allow_many", params: { count: people.length } };
}

export function people_to_name(people: string[], fields: [string, string][]): string | null {
  if (people.length < 2) return null;
  const names = people.join(", ");
  const everyone = fields.filter(([name]) => ["To", "Cc", "Bcc"].includes(name)).map(([, value]) => value).join(", ");
  return names === everyone ? null : names;
}

export function is_problem(answer: unknown): answer is AiProblem {
  return typeof answer === "object" && answer !== null && "problem" in answer;
}
