// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Aster Communications Inc.

export type SettingsSearchTab = "status" | "passwords" | "ai_apps" | "settings";

export type SettingsSearchGroup =
  | "connection"
  | "incoming"
  | "outgoing"
  | "jmap"
  | "carddav"
  | "pop3"
  | "tls"
  | "new_password"
  | "saved_passwords"
  | "ai_apps"
  | "ai_activity"
  | "ai_blocked"
  | "general"
  | "send_addresses"
  | "builtin_tags"
  | "client_setup"
  | "support"
  | "ports"
  | "outbox"
  | "diagnostics"
  | "updates"
  | "advanced";

export type SettingsSearchRequirement = "outbox" | "data_dir" | "tls" | "bridge_access";

export interface SettingsSearchEntry {
  id: string;
  group: SettingsSearchGroup;
  label_key: string;
  label?: string;
  label_params?: Record<string, string>;
  description_key?: string;
  keywords_key?: string;
  requires?: SettingsSearchRequirement;
}

export const SETTINGS_SEARCH_GROUP_KEYS: Record<SettingsSearchGroup, string> = {
  connection: "search_group_connection",
  incoming: "section_incoming",
  outgoing: "section_outgoing",
  jmap: "section_jmap",
  carddav: "section_carddav",
  pop3: "section_pop3",
  tls: "section_tls",
  new_password: "passwords_new_section",
  saved_passwords: "passwords_saved_section",
  ai_apps: "ai_tab_apps",
  ai_activity: "ai_tab_activity",
  ai_blocked: "ai_tab_blocked",
  general: "section_general",
  send_addresses: "section_send_addresses",
  builtin_tags: "section_builtin_tags",
  client_setup: "section_email_client_setup",
  support: "section_support",
  ports: "section_port_config",
  outbox: "section_outbox",
  diagnostics: "section_diagnostics",
  updates: "section_updates",
  advanced: "section_advanced",
};

export const SETTINGS_SEARCH_TAB_KEYS: Record<SettingsSearchTab, string> = {
  status: "nav_configuration",
  passwords: "nav_app_passwords",
  ai_apps: "nav_ai_apps",
  settings: "nav_settings",
};

const STATUS_GROUPS: ReadonlySet<SettingsSearchGroup> = new Set(["connection", "incoming", "outgoing", "jmap", "carddav", "pop3", "tls"]);
const PASSWORD_GROUPS: ReadonlySet<SettingsSearchGroup> = new Set(["new_password", "saved_passwords"]);
const AI_GROUPS: ReadonlySet<SettingsSearchGroup> = new Set(["ai_apps", "ai_activity", "ai_blocked"]);

export function settings_search_tab(group: SettingsSearchGroup): SettingsSearchTab {
  if (STATUS_GROUPS.has(group)) return "status";
  if (PASSWORD_GROUPS.has(group)) return "passwords";
  if (AI_GROUPS.has(group)) return "ai_apps";
  return "settings";
}

function server_fields(
  group: SettingsSearchGroup,
  fields: [string, string, SettingsSearchRequirement?][],
): SettingsSearchEntry[] {
  return fields.map(([field, label_key, requires]) => ({
    id: `${group}_${field}`,
    group,
    label_key,
    keywords_key: `search_kw_${group}`,
    requires: requires ?? "bridge_access",
  }));
}

export const SETTINGS_SEARCH_CLIENTS = ["Thunderbird", "Outlook", "Apple Mail"] as const;

export const SETTINGS_SEARCH_REGISTRY: SettingsSearchEntry[] = [
  { id: "connection_status", group: "connection", label_key: "search_connection_status", keywords_key: "search_kw_connection", requires: "bridge_access" },
  { id: "connection_last_client", group: "connection", label_key: "status_card_last_client", keywords_key: "search_kw_connection", requires: "bridge_access" },
  { id: "incoming_server", group: "incoming", label_key: "section_incoming", keywords_key: "search_kw_incoming", requires: "bridge_access" },
  ...server_fields("incoming", [
    ["hostname", "field_hostname"],
    ["port", "field_port"],
    ["security", "field_connection_security"],
    ["implicit_tls_port", "field_implicit_tls_port", "tls"],
    ["auth_method", "field_auth_method"],
    ["username", "field_username"],
  ]),
  { id: "outgoing_server", group: "outgoing", label_key: "section_outgoing", keywords_key: "search_kw_outgoing", requires: "bridge_access" },
  ...server_fields("outgoing", [
    ["hostname", "field_hostname"],
    ["port", "field_port"],
    ["security", "field_connection_security"],
    ["implicit_tls_port", "field_implicit_tls_port", "tls"],
  ]),
  { id: "jmap_server", group: "jmap", label_key: "section_jmap", keywords_key: "search_kw_jmap", requires: "bridge_access" },
  ...server_fields("jmap", [
    ["session_url", "field_session_url"],
    ["hostname", "field_hostname"],
    ["port", "field_port"],
    ["username", "field_username"],
  ]),
  { id: "carddav_server", group: "carddav", label_key: "section_carddav", keywords_key: "search_kw_carddav", requires: "bridge_access" },
  ...server_fields("carddav", [
    ["url", "field_carddav_url"],
    ["caldav_url", "field_caldav_url"],
    ["hostname", "field_hostname"],
    ["port", "field_port"],
    ["username", "field_username"],
  ]),
  { id: "pop3_server", group: "pop3", label_key: "section_pop3", keywords_key: "search_kw_pop3", requires: "bridge_access" },
  ...server_fields("pop3", [
    ["hostname", "field_hostname"],
    ["port", "field_port"],
    ["security", "field_connection_security"],
    ["implicit_tls_port", "field_implicit_tls_port", "tls"],
    ["username", "field_username"],
  ]),
  { id: "tls_certificate", group: "tls", label_key: "section_tls", description_key: "tls_hint", keywords_key: "search_kw_tls", requires: "tls" },
  { id: "tls_fingerprint", group: "tls", label_key: "tls_cert_sha256", keywords_key: "search_kw_tls", requires: "tls" },
  { id: "tls_cert_path", group: "tls", label_key: "tls_cert_path", keywords_key: "search_kw_tls", requires: "tls" },
  { id: "new_password", group: "new_password", label_key: "passwords_new_section", description_key: "passwords_subtitle", keywords_key: "search_kw_new_password", requires: "bridge_access" },
  { id: "saved_passwords", group: "saved_passwords", label_key: "passwords_saved_section", keywords_key: "search_kw_saved_passwords", requires: "bridge_access" },
  { id: "ai_connect", group: "ai_apps", label_key: "nav_ai_apps", keywords_key: "search_kw_ai_apps", requires: "bridge_access" },
  { id: "ai_activity", group: "ai_activity", label_key: "ai_tab_activity", keywords_key: "search_kw_ai_apps", requires: "bridge_access" },
  { id: "ai_block", group: "ai_blocked", label_key: "ai_block_section", description_key: "ai_block_hint", keywords_key: "search_kw_ai_blocked", requires: "bridge_access" },
  { id: "ai_codes", group: "ai_blocked", label_key: "ai_codes_title", description_key: "ai_codes_body", keywords_key: "search_kw_ai_blocked", requires: "bridge_access" },
  { id: "launch_on_startup", group: "general", label_key: "launch_on_startup", description_key: "launch_on_startup_hint", keywords_key: "search_kw_launch_on_startup" },
  { id: "close_to_tray", group: "general", label_key: "close_to_tray", description_key: "close_to_tray_hint", keywords_key: "search_kw_close_to_tray" },
  { id: "run_in_background", group: "general", label_key: "run_in_background", description_key: "run_in_background_hint", keywords_key: "search_kw_run_in_background" },
  { id: "full_mail_history", group: "general", label_key: "full_mail_history", description_key: "full_mail_history_hint", keywords_key: "search_kw_full_mail_history" },
  { id: "require_post_quantum", group: "general", label_key: "require_post_quantum", description_key: "require_post_quantum_hint", keywords_key: "search_kw_require_post_quantum" },
  { id: "send_addresses", group: "send_addresses", label_key: "section_send_addresses", description_key: "send_addresses_hint", keywords_key: "search_kw_send_addresses" },
  { id: "builtin_tags", group: "builtin_tags", label_key: "section_builtin_tags", description_key: "builtin_tags_hint", keywords_key: "search_kw_builtin_tags" },
  ...SETTINGS_SEARCH_CLIENTS.map((client): SettingsSearchEntry => ({
    id: `setup_${client.toLowerCase().replace(/\s+/g, "_")}`,
    group: "client_setup",
    label_key: "setup_with_client",
    label_params: { client },
    keywords_key: "search_kw_client_setup",
  })),
  { id: "help_center", group: "support", label_key: "help_center", keywords_key: "search_kw_help_center" },
  { id: "report_bug", group: "support", label_key: "report_bug", keywords_key: "search_kw_report_bug" },
  { id: "imap_port", group: "ports", label_key: "imap_port", description_key: "port_config_hint", keywords_key: "search_kw_ports" },
  { id: "smtp_port", group: "ports", label_key: "smtp_port", description_key: "port_config_hint", keywords_key: "search_kw_ports" },
  { id: "outbox", group: "outbox", label_key: "section_outbox", description_key: "auto_sync_note", keywords_key: "search_kw_outbox", requires: "outbox" },
  { id: "diagnostics_logs", group: "diagnostics", label_key: "diagnostics_logs_label", description_key: "diagnostics_logs_hint", keywords_key: "search_kw_diagnostics" },
  { id: "diagnostics_bundle", group: "diagnostics", label_key: "diagnostics_bundle_label", description_key: "diagnostics_bundle_sub", keywords_key: "search_kw_diagnostics" },
  { id: "updates", group: "updates", label_key: "updates_app_row", description_key: "update_check_now", keywords_key: "search_kw_updates" },
  { id: "open_data_folder", group: "advanced", label_key: "open_data_folder", description_key: "open_data_folder_sub", keywords_key: "search_kw_open_data_folder", requires: "data_dir" },
  { id: "repair_cache", group: "advanced", label_key: "repair_cache", description_key: "repair_cache_sub", keywords_key: "search_kw_repair_cache" },
  { id: "recipient_key", group: "advanced", label_key: "recipient_key", description_key: "recipient_key_sub", keywords_key: "search_kw_recipient_key" },
  { id: "reset_bridge", group: "advanced", label_key: "reset_bridge", description_key: "reset_bridge_sub", keywords_key: "search_kw_reset_bridge" },
];

export type SearchTranslate = (key: string, params?: Record<string, string>) => string;

export interface SettingsSearchHit {
  entry: SettingsSearchEntry;
  label: string;
  group_label: string;
  tab: SettingsSearchTab;
  score: number;
}

interface PreparedEntry {
  entry: SettingsSearchEntry;
  label: string;
  group_label: string;
  label_text: string;
  label_words: string[];
  keyword_words: string[];
  context_words: string[];
  description_text: string;
  description_words: string[];
}

const WORD_SPLIT = /[^\p{L}\p{N}]+/u;
const COMBINING = /[̀-ͯ]/g;
const PLACEHOLDER = /\{\{[^}]*\}\}/g;

const SCORE_LABEL_EXACT = 1000;
const SCORE_LABEL_PREFIX = 900;
const SCORE_LABEL_PHRASE = 800;
const SCORE_KEYWORD_EXACT = 700;
const SCORE_WORDS_BASE = 100;

const FIELD_WEIGHTS = { label: 4, keyword: 3, context: 2, description: 1 } as const;

export function normalize_search_text(value: string): string {
  return value
    .replace(PLACEHOLDER, " ")
    .normalize("NFKD")
    .replace(COMBINING, "")
    .toLowerCase()
    .replace(/\s+/g, " ")
    .trim();
}

export function split_search_words(value: string): string[] {
  return normalize_search_text(value).split(WORD_SPLIT).filter((word) => word.length > 0);
}

export function is_searchable_query(query: string): boolean {
  return normalize_search_text(query).length >= 2;
}

export function edit_distance(a: string, b: string, limit: number): number {
  if (Math.abs(a.length - b.length) > limit) return limit + 1;
  let previous = Array.from({ length: b.length + 1 }, (_, j) => j);
  let before_previous: number[] = [];
  for (let i = 1; i <= a.length; i++) {
    const current = [i];
    let row_min = i;
    for (let j = 1; j <= b.length; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      let value = Math.min(previous[j] + 1, current[j - 1] + 1, previous[j - 1] + cost);
      if (i > 1 && j > 1 && a[i - 1] === b[j - 2] && a[i - 2] === b[j - 1]) {
        value = Math.min(value, before_previous[j - 2] + 1);
      }
      current.push(value);
      row_min = Math.min(row_min, value);
    }
    if (row_min > limit) return limit + 1;
    before_previous = previous;
    previous = current;
  }
  return previous[b.length];
}

function typo_limit(word: string): number {
  if (word.length >= 8) return 2;
  if (word.length >= 4) return 1;
  return 0;
}

function word_strength(query_word: string, words: string[], text: string): number {
  let best = 0;
  const limit = typo_limit(query_word);
  for (const word of words) {
    if (word === query_word) return 1;
    if (word.startsWith(query_word)) {
      best = Math.max(best, 0.8);
      continue;
    }
    if (best >= 0.6 || limit === 0) continue;
    if (edit_distance(query_word, word, limit) <= limit) best = Math.max(best, 0.4);
    else if (word.length > query_word.length && edit_distance(query_word, word.slice(0, query_word.length), limit) <= limit) {
      best = Math.max(best, 0.35);
    }
  }
  if (best < 0.6 && query_word.length >= 3 && text.includes(query_word)) best = 0.6;
  return best;
}

const WORD_CHAR = /[\p{L}\p{N}]/u;

export function includes_at_word_start(text: string, query: string): boolean {
  let from = text.indexOf(query);
  while (from !== -1) {
    if (from === 0 || !WORD_CHAR.test(text[from - 1])) return true;
    from = text.indexOf(query, from + 1);
  }
  return false;
}

function split_keywords(value: string): string[] {
  return value.split(/[,]/).flatMap((part) => split_search_words(part));
}

export function prepare_settings_index(entries: SettingsSearchEntry[], t: SearchTranslate): PreparedEntry[] {
  return entries.map((entry) => {
    const label = entry.label ?? t(entry.label_key, entry.label_params);
    const group_label = t(SETTINGS_SEARCH_GROUP_KEYS[entry.group]);
    const description = entry.description_key ? t(entry.description_key) : "";
    const keywords = entry.keywords_key ? t(entry.keywords_key) : "";
    return {
      entry,
      label,
      group_label,
      label_text: normalize_search_text(label),
      label_words: split_search_words(label),
      keyword_words: split_keywords(keywords),
      context_words: split_search_words(group_label),
      description_text: normalize_search_text(description),
      description_words: split_search_words(description),
    };
  });
}

function score_entry(prepared: PreparedEntry, query: string, query_words: string[]): number {
  if (prepared.label_text === query) return SCORE_LABEL_EXACT;
  if (prepared.label_text.startsWith(query)) return SCORE_LABEL_PREFIX;
  if (query.length >= 3 && includes_at_word_start(prepared.label_text, query)) return SCORE_LABEL_PHRASE;
  if (query_words.length === 1 && prepared.keyword_words.includes(query_words[0])) return SCORE_KEYWORD_EXACT;

  let total = 0;
  for (const query_word of query_words) {
    const strength = Math.max(
      word_strength(query_word, prepared.label_words, prepared.label_text) * FIELD_WEIGHTS.label,
      word_strength(query_word, prepared.keyword_words, prepared.keyword_words.join(" ")) * FIELD_WEIGHTS.keyword,
      word_strength(query_word, prepared.context_words, prepared.context_words.join(" ")) * FIELD_WEIGHTS.context,
      word_strength(query_word, prepared.description_words, prepared.description_text) * FIELD_WEIGHTS.description,
    );
    if (strength === 0) return 0;
    total += strength;
  }
  return SCORE_WORDS_BASE + (total / (query_words.length * FIELD_WEIGHTS.label)) * SCORE_WORDS_BASE;
}

export function rank_settings(index: PreparedEntry[], raw_query: string, limit = 12): SettingsSearchHit[] {
  if (!is_searchable_query(raw_query)) return [];
  const query = normalize_search_text(raw_query);
  const query_words = split_search_words(raw_query);
  if (query_words.length === 0) return [];
  const hits: SettingsSearchHit[] = [];
  const seen = new Set<string>();
  index.forEach((prepared) => {
    const score = score_entry(prepared, query, query_words);
    if (score <= 0 || seen.has(prepared.entry.id)) return;
    seen.add(prepared.entry.id);
    hits.push({ entry: prepared.entry, label: prepared.label, group_label: prepared.group_label, tab: settings_search_tab(prepared.entry.group), score });
  });
  hits.sort((a, b) => b.score - a.score || index.findIndex((p) => p.entry.id === a.entry.id) - index.findIndex((p) => p.entry.id === b.entry.id));
  return hits.slice(0, limit);
}

export function available_settings_entries(
  available: Record<SettingsSearchRequirement, boolean>,
  extra: SettingsSearchEntry[] = [],
): SettingsSearchEntry[] {
  return [...SETTINGS_SEARCH_REGISTRY, ...extra].filter((entry) => {
    if (entry.requires && !available[entry.requires]) return false;
    if (entry.requires === "tls" && !available.bridge_access) return false;
    return true;
  });
}

export function app_password_entries(passwords: { id: string; label: string }[]): SettingsSearchEntry[] {
  return passwords
    .filter((password) => password.label.trim().length > 0)
    .map((password): SettingsSearchEntry => ({
      id: `app_password_${password.id}`,
      group: "saved_passwords",
      label_key: "passwords_saved_section",
      label: password.label,
      keywords_key: "search_kw_saved_passwords",
      requires: "bridge_access",
    }));
}

export function search_result_context(hit: SettingsSearchHit, t: SearchTranslate): string {
  if (hit.label === hit.group_label) return t(SETTINGS_SEARCH_TAB_KEYS[hit.tab]);
  return hit.group_label;
}

export function is_search_shortcut(event: Pick<KeyboardEvent, "key" | "ctrlKey" | "metaKey" | "altKey">, target_is_editable: boolean): boolean {
  if (event.altKey) return false;
  if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === "f") return true;
  return event.key === "/" && !event.ctrlKey && !event.metaKey && !target_is_editable;
}

export function next_active_index(current: number, count: number, key: string): number {
  if (count === 0) return -1;
  if (key === "ArrowDown") return current < 0 ? 0 : (current + 1) % count;
  if (key === "ArrowUp") return current <= 0 ? count - 1 : current - 1;
  if (key === "Home") return 0;
  if (key === "End") return count - 1;
  return current;
}
