// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Aster Communications Inc.

import { describe, expect, it } from "vitest";

import en from "../i18n/en";
import {
  SETTINGS_SEARCH_GROUP_KEYS,
  SETTINGS_SEARCH_REGISTRY,
  SETTINGS_SEARCH_TAB_KEYS,
  app_password_entries,
  available_settings_entries,
  edit_distance,
  includes_at_word_start,
  is_search_shortcut,
  is_searchable_query,
  next_active_index,
  normalize_search_text,
  prepare_settings_index,
  rank_settings,
  search_result_context,
  settings_search_tab,
  type SearchTranslate,
} from "./settings_search";

const strings = en as Record<string, string>;

const translate: SearchTranslate = (key, params) => {
  const template = strings[key];
  if (template === undefined) throw new Error(`missing key ${key}`);
  return template.replace(/\{\{(\w+)\}\}/g, (_, name: string) => params?.[name] ?? "");
};

const all_available = { outbox: true, data_dir: true, tls: true, bridge_access: true };
const saved_passwords = [{ id: "a1", label: "Laptop mail app" }, { id: "b2", label: "Phone" }];
const everything = prepare_settings_index(available_settings_entries(all_available, app_password_entries(saved_passwords)), translate);

function top_ids(query: string, count = 1) {
  return rank_settings(everything, query).slice(0, count).map((hit) => hit.entry.id);
}

function shortcut(key: string, extra: Partial<{ ctrlKey: boolean; metaKey: boolean; altKey: boolean }> = {}) {
  return { key, ctrlKey: false, metaKey: false, altKey: false, ...extra };
}

describe("settings search registry", () => {
  it("uses unique ids", () => {
    const ids = SETTINGS_SEARCH_REGISTRY.map((entry) => entry.id);
    expect(new Set(ids).size).toBe(ids.length);
  });

  it("resolves every key in the English strings", () => {
    for (const entry of SETTINGS_SEARCH_REGISTRY) {
      for (const key of [entry.label_key, entry.description_key, entry.keywords_key]) {
        if (key) expect(strings[key], key).toBeTypeOf("string");
      }
    }
    for (const key of [...Object.values(SETTINGS_SEARCH_GROUP_KEYS), ...Object.values(SETTINGS_SEARCH_TAB_KEYS)]) {
      expect(strings[key], key).toBeTypeOf("string");
    }
  });

  it("defines the search interface strings", () => {
    for (const key of [
      "settings_search_placeholder",
      "settings_search_label",
      "settings_search_clear",
      "settings_search_shortcut_hint",
      "settings_search_results",
      "settings_search_results_one",
      "settings_search_empty_title",
      "settings_search_empty_body",
    ]) {
      expect(strings[key], key).toBeTypeOf("string");
    }
  });

  it("covers every settings group", () => {
    const groups = new Set(SETTINGS_SEARCH_REGISTRY.map((entry) => entry.group));
    expect([...groups].sort()).toEqual(Object.keys(SETTINGS_SEARCH_GROUP_KEYS).sort());
  });

  it("hides entries whose section is not shown", () => {
    const ids = available_settings_entries({ outbox: false, data_dir: false, tls: false, bridge_access: true }).map((entry) => entry.id);
    expect(ids).not.toContain("outbox");
    expect(ids).not.toContain("open_data_folder");
    expect(ids).not.toContain("tls_certificate");
    expect(ids).not.toContain("incoming_implicit_tls_port");
    expect(ids).toContain("incoming_port");
    expect(ids).toContain("reset_bridge");
  });

  it("hides configuration and password entries without Bridge access", () => {
    const ids = available_settings_entries({ ...all_available, bridge_access: false }, app_password_entries(saved_passwords)).map((entry) => entry.id);
    expect(ids).not.toContain("incoming_hostname");
    expect(ids).not.toContain("new_password");
    expect(ids).not.toContain("app_password_a1");
    expect(ids).not.toContain("tls_certificate");
    expect(ids).toContain("launch_on_startup");
  });

  it("maps every group to the tab that shows it", () => {
    expect(settings_search_tab("incoming")).toBe("status");
    expect(settings_search_tab("connection")).toBe("status");
    expect(settings_search_tab("tls")).toBe("status");
    expect(settings_search_tab("saved_passwords")).toBe("passwords");
    expect(settings_search_tab("new_password")).toBe("passwords");
    expect(settings_search_tab("ai_apps")).toBe("ai_apps");
    expect(settings_search_tab("ai_activity")).toBe("ai_apps");
    expect(settings_search_tab("ai_blocked")).toBe("ai_apps");
    expect(settings_search_tab("ports")).toBe("settings");
    expect(settings_search_tab("advanced")).toBe("settings");
  });

  it("builds an entry for each named app password", () => {
    const entries = app_password_entries([...saved_passwords, { id: "c3", label: "  " }]);
    expect(entries.map((entry) => entry.id)).toEqual(["app_password_a1", "app_password_b2"]);
    expect(entries[0].label).toBe("Laptop mail app");
  });
});

describe("rank_settings", () => {
  it("ignores queries shorter than two characters", () => {
    expect(is_searchable_query("a")).toBe(false);
    expect(is_searchable_query("  ")).toBe(false);
    expect(rank_settings(everything, "p")).toEqual([]);
    expect(is_searchable_query("im")).toBe(true);
  });

  it("puts an exact label first", () => {
    expect(top_ids("IMAP port")).toEqual(["imap_port"]);
    expect(top_ids("reset bridge")).toEqual(["reset_bridge"]);
  });

  it("ranks whole-word label matches above matches inside a word", () => {
    expect(top_ids("port", 5)).toEqual(["incoming_port", "outgoing_port", "jmap_port", "carddav_port", "pop3_port"]);
    const port_ids = rank_settings(everything, "port", 20).map((hit) => hit.entry.id);
    expect(port_ids.indexOf("smtp_port")).toBeLessThan(port_ids.indexOf("report_bug"));
    expect(includes_at_word_start("imap port", "port")).toBe(true);
    expect(includes_at_word_start("require post-quantum protection", "quantum")).toBe(true);
    expect(includes_at_word_start("report a bug", "port")).toBe(false);
  });

  it("matches label prefixes", () => {
    expect(top_ids("launch")).toEqual(["launch_on_startup"]);
  });

  it("matches keywords", () => {
    expect(top_ids("autostart")).toEqual(["launch_on_startup"]);
    expect(top_ids("aliases")).toEqual(["send_addresses"]);
    expect(top_ids("kyber")).toEqual(["require_post_quantum"]);
  });

  it("tolerates typos", () => {
    expect(top_ids("diagnostcs", 2)).toEqual(expect.arrayContaining(["diagnostics_logs", "diagnostics_bundle"]));
    expect(top_ids("thunderbrid")).toEqual(["setup_thunderbird"]);
  });

  it("finds every mail app setup entry", () => {
    const ids = rank_settings(everything, "set up with").map((hit) => hit.entry.id);
    expect(ids).toEqual(expect.arrayContaining(["setup_thunderbird", "setup_outlook", "setup_apple_mail"]));
  });

  it("ignores case and accents", () => {
    expect(normalize_search_text("  Rèset   BRIDGE ")).toBe("reset bridge");
    expect(top_ids("RÉSET")).toEqual(["reset_bridge"]);
  });

  it("returns nothing for unrelated text", () => {
    expect(rank_settings(everything, "zzqxv")).toEqual([]);
  });

  it("returns translated labels and group names", () => {
    const [hit] = rank_settings(everything, "smtp port");
    expect(hit.label).toBe(strings.smtp_port);
    expect(hit.group_label).toBe(strings.section_port_config);
  });

  it("finds configuration fields in every server section", () => {
    const hits = rank_settings(everything, "hostname");
    expect(hits.map((hit) => hit.entry.id)).toEqual(["incoming_hostname", "outgoing_hostname", "jmap_hostname", "carddav_hostname", "pop3_hostname"]);
    expect(new Set(hits.map((hit) => search_result_context(hit, translate))).size).toBe(5);
    expect(hits.every((hit) => hit.tab === "status")).toBe(true);
  });

  it("finds sections by protocol name", () => {
    expect(top_ids("incoming")).toEqual(["incoming_server"]);
    expect(top_ids("contacts")).toEqual(["carddav_server"]);
    expect(top_ids("certificate", 2)).toEqual(["tls_fingerprint", "tls_cert_path"]);
  });

  it("finds app passwords by their label", () => {
    const [hit] = rank_settings(everything, "laptop");
    expect(hit.entry.id).toBe("app_password_a1");
    expect(hit.tab).toBe("passwords");
    expect(search_result_context(hit, translate)).toBe(strings.passwords_saved_section);
  });

  it("shows the tab name when the result is a whole section", () => {
    const [hit] = rank_settings(everything, "incoming server");
    expect(hit.entry.id).toBe("incoming_server");
    expect(search_result_context(hit, translate)).toBe(strings.nav_configuration);
  });

  it("finds AI apps by the name of an app and by what they hide", () => {
    expect(rank_settings(everything, "claude")[0].entry.id).toBe("ai_connect");
    expect(rank_settings(everything, "sign-in codes")[0].entry.id).toBe("ai_codes");
    expect(rank_settings(everything, "blocked mail")[0].tab).toBe("ai_apps");
  });

  it("caps the result count", () => {
    expect(rank_settings(everything, "se", 3).length).toBeLessThanOrEqual(3);
  });
});

describe("edit_distance", () => {
  it("counts transpositions as one edit", () => {
    expect(edit_distance("ports", "prots", 2)).toBe(1);
    expect(edit_distance("same", "same", 1)).toBe(0);
    expect(edit_distance("abc", "xyzuvw", 1)).toBe(2);
  });
});

describe("keyboard helpers", () => {
  it("opens search with Ctrl+F or Command+F anywhere", () => {
    expect(is_search_shortcut(shortcut("f", { ctrlKey: true }), false)).toBe(true);
    expect(is_search_shortcut(shortcut("F", { metaKey: true }), true)).toBe(true);
    expect(is_search_shortcut(shortcut("f", { ctrlKey: true, altKey: true }), false)).toBe(false);
  });

  it("opens search with slash outside text fields", () => {
    expect(is_search_shortcut(shortcut("/"), false)).toBe(true);
    expect(is_search_shortcut(shortcut("/"), true)).toBe(false);
    expect(is_search_shortcut(shortcut("f"), false)).toBe(false);
  });

  it("wraps the active result with the arrow keys", () => {
    expect(next_active_index(-1, 3, "ArrowDown")).toBe(0);
    expect(next_active_index(2, 3, "ArrowDown")).toBe(0);
    expect(next_active_index(0, 3, "ArrowUp")).toBe(2);
    expect(next_active_index(1, 3, "Home")).toBe(0);
    expect(next_active_index(0, 3, "End")).toBe(2);
    expect(next_active_index(1, 3, "Tab")).toBe(1);
    expect(next_active_index(0, 0, "ArrowDown")).toBe(-1);
  });
});
