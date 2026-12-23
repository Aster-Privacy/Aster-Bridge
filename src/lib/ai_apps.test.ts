// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Aster Communications Inc.

/// <reference types="vite/client" />
import { describe, expect, it } from "vitest";
import en from "@/i18n/en";
import type { AiAppsOverview, AiEvent, AiRequest } from "@/api";
import {
  ABILITIES,
  MODES,
  action_key,
  ability_key,
  ai_apps_page,
  apps_to_connect,
  is_problem,
  mode_key,
  mode_line_key,
  is_looser,
  app_logo,
  mode_to_offer,
  real_name,
  ability_change,
  allowed_people_key,
  answered_key,
  unreachable_key,
  activity_answer,
  request_inbox,
  outcome_key,
  people_label,
  people_to_name,
  items_label,
  next_misses,
  next_request,
  seconds_left,
  sentence_part,
} from "./ai_apps";

const overview: AiAppsOverview = {
  on: true,
  running: true,
  hides_codes: false,
  introduced: true,
  blocks: [],
  apps: [
    { id: "a", name: "Claude", mode: "ask", abilities: ["read"], created_at: 1, last_used_at: null, always_allowed: [] },
  ],
};

describe("connecting again", () => {
  const apps = [{ ...overview.apps[0], mode: "read_only" as const }];

  it("offers the mode the app already has", () => {
    expect(mode_to_offer("Claude", apps)).toBe("read_only");
    expect(mode_to_offer("  claude ", apps)).toBe("read_only");
  });

  it("offers to ask first for a new app", () => {
    expect(mode_to_offer("Cursor", apps)).toBe("ask");
    expect(mode_to_offer("", apps)).toBe("ask");
  });
});

describe("naming an app", () => {
  const known = [
    { id: "claude", name: "Claude", found: true, also: ["Claude Desktop"] },
    { id: "chatgpt", name: "ChatGPT and Codex", found: false, also: ["Codex"] },
  ];

  it("recognizes the other names of an app", () => {
    expect(real_name(" claude-desktop ", known)).toBe("Claude");
    expect(real_name("codex", known)).toBe("ChatGPT and Codex");
    expect(real_name("chatgpt", known)).toBe("ChatGPT and Codex");
  });

  it("keeps a name it does not know", () => {
    expect(real_name(" My helper ", known)).toBe("My helper");
    expect(real_name("---", known)).toBe("---");
  });
});

describe("app logos", () => {
  const pictures = Object.keys(import.meta.glob("../../public/ai_apps/*.svg", { query: "?raw" })).map((path) => path.replace("../../public", ""));

  it("has a picture for every app Bridge can set up", () => {
    const names = ["Claude", "Claude Code", "ChatGPT and Codex", "Cursor", "Visual Studio Code", "Grok Build", "Gemini CLI"];
    for (const name of names) {
      const logo = app_logo(name);
      expect(logo, name).not.toBeNull();
      expect(pictures, name).toContain(logo?.src);
    }
    expect(app_logo("claude code")?.src).toBe(app_logo("Claude Code")?.src);
    expect(app_logo("Claude")?.src).not.toBe(app_logo("Claude Code")?.src);
  });

  it("follows the theme when a logo has one color", () => {
    expect(app_logo("Cursor")?.one_color).toBe(true);
    expect(app_logo("Claude")?.one_color).toBe(false);
  });

  it("has none for other apps", () => {
    expect(app_logo("My helper")).toBeNull();
    expect(app_logo("constructor")).toBeNull();
  });
});

describe("changing access", () => {
  it("knows when an app gets to do more on its own", () => {
    expect(is_looser("read_only", "ask")).toBe(true);
    expect(is_looser("ask", "automatic")).toBe(true);
    expect(is_looser("automatic", "ask")).toBe(false);
    expect(is_looser("ask", "ask")).toBe(false);
  });
});

describe("wording", () => {
  const strings = en as Record<string, string>;

  it("has a string for every mode, ability, action, and result", () => {
    for (const mode of MODES) {
      expect(strings[mode_key(mode)]).toBeTruthy();
      expect(strings[mode_line_key(mode)]).toBeTruthy();
    }
    for (const ability of ABILITIES) expect(strings[ability_key(ability)]).toBeTruthy();
    const actions = [
      "list_folders", "search_mail", "read_message", "read_conversation", "save_draft", "send_mail", "move_mail",
      "label_mail", "mark_mail", "trash_mail", "delete_forever", "read_attachment", "save_attachment", "read_contacts",
      "change_contact", "delete_contact", "read_calendar", "change_event", "trash_event", "read_rules", "change_rule", "delete_rule", "read_aliases",
      "change_alias", "delete_alias",
      "change_folder", "delete_folder", "change_label", "report_spam", "not_spam", "block_sender", "unblock_sender", "unsubscribe", "whats_new",
      "schedule_mail", "list_scheduled", "cancel_scheduled",
      "read_vacation", "set_vacation", "stop_vacation",
    ];
    for (const action of actions) {
      expect(action_key(action, "done")).toBe(`ai_action_${action}`);
      expect(strings[action_key(action, "done")]).toBeTruthy();
    }
    const outcomes = ["approved", "declined", "expired", "read_only", "ability_off", "blocked", "stopped", "failed"];
    for (const outcome of outcomes) expect(strings[outcome_key(outcome) ?? ""]).toBeTruthy();
  });

  it("never says something happened when it didn't", () => {
    for (const outcome of ["declined", "expired", "read_only", "ability_off", "blocked", "stopped", "failed", "odd"]) {
      expect(action_key("send_mail", outcome)).toBe("ai_attempt_send_mail");
    }
    for (const outcome of ["done", "approved"]) expect(action_key("send_mail", outcome)).toBe("ai_action_send_mail");
    expect(strings.ai_attempt_send_mail).toBe("Send an email");
    expect(action_key("fly", "declined")).toBe("ai_attempt_other");
    for (const key of Object.keys(strings).filter((one) => one.startsWith("ai_action_"))) {
      expect(strings[key.replace("ai_action_", "ai_attempt_")], key).toBeTruthy();
    }
  });

  it("falls back for an action or result it doesn't know", () => {
    expect(action_key("fly", "done")).toBe("ai_action_other");
    expect(outcome_key("odd")).toBe("ai_outcome_failed");
    expect(outcome_key("done")).toBeNull();
  });
});

describe("apps_to_connect", () => {
  it("lists found apps first and leaves out connected ones", () => {
    const known = [
      { id: "claude", name: "Claude", also: [], found: true },
      { id: "gemini", name: "Gemini CLI", also: [], found: false },
      { id: "cursor", name: "Cursor", also: [], found: true },
    ];
    expect(apps_to_connect(known, overview).map((one) => one.id)).toEqual(["cursor", "gemini"]);
  });

  it("matches names the way Bridge does, whatever the letter case", () => {
    const named = { ...overview, apps: [{ ...overview.apps[0], name: "cLAUDE" }] };
    expect(apps_to_connect([{ id: "claude", name: "Claude", also: [], found: true }], named)).toEqual([]);
  });
});

describe("ability_change", () => {
  it("names only the ability that was switched", () => {
    expect(ability_change("read", true)).toEqual({ on: ["read"] });
    expect(ability_change("read", false)).toEqual({ off: ["read"] });
  });
});

describe("activity_answer", () => {
  const event = (seq: number) => ({ seq, at: 0, app: "Claude", action: "read_message", outcome: "done", items: 1 }) as AiEvent;

  it("lists the newest events first", () => {
    expect(activity_answer({ events: [event(1), event(2)] })?.map(({ seq }) => seq)).toEqual([2, 1]);
    expect(activity_answer({ events: [] })).toEqual([]);
  });

  it("never passes off a failure as an empty log", () => {
    expect(activity_answer({ problem: { code: "failed", text: "" } })).toBeNull();
    expect(activity_answer(undefined)).toBeNull();
  });
});

describe("allowed_people_key", () => {
  it("promises to ask again only when the mode does", () => {
    expect(en[allowed_people_key("ask") as keyof typeof en]).toBe("You chose to always allow mail to these people.");
    expect(en[allowed_people_key("automatic") as keyof typeof en]).toContain("people you've written to");
  });
});

describe("unreachable_key", () => {
  it("says why a connected app can't reach mail yet", () => {
    expect(unreachable_key({ on: true, running: true })).toBeNull();
    expect(unreachable_key({ on: true, running: false })).toBe("ai_not_running");
    expect(en[unreachable_key({ on: false, running: true }) as keyof typeof en]).toContain("AI apps are off");
    expect(unreachable_key({ on: false, running: false })).toBe("ai_all_off");
    expect(unreachable_key({ on: true, running: false, door_failed: true })).toBe("ai_cant_connect");
    expect(unreachable_key({ on: false, running: false, door_failed: true })).toBe("ai_all_off");
  });
});

describe("next_misses", () => {
  it("counts failures in a row and starts over after a success", () => {
    expect(next_misses(0, false)).toBe(1);
    expect(next_misses(1, false)).toBe(2);
    expect(next_misses(5, true)).toBe(0);
  });
});

describe("the note after putting off a request", () => {
  it("says where to answer later", () => {
    expect(en.ai_put_off).toBe("To answer later, open the AI apps page in Aster Bridge.");
  });
});

describe("request_inbox", () => {
  const request = (id: string) => ({ id, seconds_left: 300 }) as AiRequest;

  it("keeps a newer event when an older refresh answers late", () => {
    const inbox = request_inbox();
    const answered = inbox.refresh_started();
    expect(inbox.event([request("new")])).toEqual([request("new")]);
    expect(answered([])).toBeNull();
  });

  it("keeps the answer of the latest refresh", () => {
    const inbox = request_inbox();
    const first = inbox.refresh_started();
    const second = inbox.refresh_started();
    expect(second([request("b")])).toEqual([request("b")]);
    expect(first([request("a")])).toBeNull();
  });
});

describe("requests", () => {
  const request = (id: string) => ({
    id, app_id: "a", app: "Claude", title: "Send an email", fields: [], body: null, people: [], seconds_left: 300, in_app: false,
  });

  it("turns a title into the end of a sentence", () => {
    expect(sentence_part("Send an email")).toBe("send an email");
    expect(sentence_part("")).toBe("");
  });

  it("shows the oldest request that wasn't put off", () => {
    const waiting = [request("1"), request("2")];
    expect(next_request(waiting, new Set())?.id).toBe("1");
    expect(next_request(waiting, new Set(["1"]))?.id).toBe("2");
    expect(next_request(waiting, new Set(["1", "2"]))).toBeNull();
  });

  it("leaves a question asked in the AI app alone until the person opens it", () => {
    const waiting = [{ ...request("1"), in_app: true }, request("2")];
    expect(next_request(waiting, new Set())?.id).toBe("2");
    expect(next_request(waiting, new Set(["2"]))).toBeNull();
    expect(next_request(waiting, new Set(), new Set(["1"]))?.id).toBe("1");
  });

  it("says where an answer came from", () => {
    const event = (answered_in: AiEvent["answered_in"]) => ({ answered_in }) as AiEvent;
    expect(en[answered_key(event("ai_app")) as keyof typeof en]).toBe("Answered in the AI app");
    expect(en[answered_key(event("bridge")) as keyof typeof en]).toBe("Answered in Aster Bridge");
    expect(answered_key(event(null))).toBeNull();
  });

  it("counts down from the moment the request arrived and stops at zero", () => {
    expect(seconds_left(request("1"), 10_000, 10_000)).toBe(300);
    expect(seconds_left(request("1"), 10_000, 40_500)).toBe(270);
    expect(seconds_left(request("1"), 10_000, 9_000_000)).toBe(0);
    expect(seconds_left(request("1"), 10_000, 9_000)).toBe(300);
  });

  it("names one person and counts several", () => {
    expect(people_label([])).toBeNull();
    expect(people_label(["rosa@aster.test"])).toEqual({ key: "ai_always_allow_one", params: { person: "rosa@aster.test" } });
    expect(people_label(["a@x.test", "b@x.test"])).toEqual({ key: "ai_always_allow_many", params: { count: 2 } });
  });

  it("names several people only when others get the message too", () => {
    const people = ["a@x.test", "b@x.test"];
    expect(people_to_name(people, [["To", "a@x.test, b@x.test"], ["Subject", "Hi"]])).toBeNull();
    expect(people_to_name(people, [["To", "a@x.test"], ["Cc", "b@x.test"]])).toBeNull();
    expect(people_to_name(people, [["To", "rosa@x.test, a@x.test"], ["Cc", "b@x.test"]])).toBe("a@x.test, b@x.test");
    expect(people_to_name(["a@x.test"], [["To", "rosa@x.test, a@x.test"]])).toBeNull();
    expect(people_to_name([], [["To", "rosa@x.test"]])).toBeNull();
  });
});

describe("is_problem", () => {
  it("tells a problem from an answer", () => {
    expect(is_problem({ problem: { code: "not_found", text: "Gone." } })).toBe(true);
    expect(is_problem({ block: { id: "1" } })).toBe(false);
    expect(is_problem(null)).toBe(false);
  });
});

describe("items_label", () => {
  const event = { seq: 1, at: 1, app: "Claude", action: "search_mail", items: 0, outcome: "done", answered_in: null };

  it("counts search results, even when there are none", () => {
    expect(items_label(event)).toEqual({ key: "ai_items_many", params: { total: 0 } });
    expect(items_label({ ...event, items: 1 })).toEqual({ key: "ai_items_one", params: { total: 1 } });
  });

  it("leaves out the count when one thing changed", () => {
    expect(items_label({ ...event, action: "send_mail", items: 1 })).toBeNull();
    expect(items_label({ ...event, action: "move_mail", items: 4 })).toEqual({ key: "ai_items_many", params: { total: 4 } });
  });
});

describe("ai_apps_page", () => {
  it("opens the page a search result is on", () => {
    expect(ai_apps_page("ai_apps")).toBe("apps");
    expect(ai_apps_page("ai_activity")).toBe("activity");
    expect(ai_apps_page("ai_blocked")).toBe("blocked");
    expect(ai_apps_page("ports")).toBe("apps");
  });
});

describe("apps to connect", () => {
  const known = [{ id: "claude", name: "Claude", found: true, also: [] }];
  const with_set_up = (set_up?: boolean | null) => ({ ...overview, apps: [{ ...overview.apps[0], set_up }] });

  it("offers an app again when its settings lead elsewhere", () => {
    expect(apps_to_connect(known, with_set_up(false))).toEqual(known);
    for (const set_up of [true, null, undefined]) expect(apps_to_connect(known, with_set_up(set_up))).toEqual([]);
  });
});
