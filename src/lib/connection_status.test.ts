// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Aster Communications Inc.

import { describe, expect, it } from "vitest";

import type { BridgeServices, ConnectionInfo } from "@/api";
import {
  connection_card_state,
  latest_client_activity,
  service_lines,
  uptime_parts,
} from "./connection_status";

const info: ConnectionInfo = {
  imap_host: "127.0.0.1",
  imap_port: 1143,
  smtp_host: "127.0.0.1",
  smtp_port: 1025,
  jmap_host: "127.0.0.1",
  jmap_port: 1080,
  jmap_url: "http://127.0.0.1:1080",
  jmap_enabled: true,
  tls_enabled: false,
  imap_implicit_tls_port: 1993,
  smtp_implicit_tls_port: 1465,
  jmap_https_enabled: false,
  pop3_port: 1110,
  pop3s_port: 1995,
  carddav_port: 1081,
  carddav_url: "http://127.0.0.1:1081",
  caldav_url: "http://127.0.0.1:1081/calendars/user/",
  carddav_enabled: true,
  carddav_https_enabled: false,
};

const all_running: BridgeServices = { imap: true, smtp: true, pop3: false, jmap: true, carddav: true };

describe("connection_card_state", () => {
  it("reports connected while the bridge runs", () => {
    expect(connection_card_state(true, null)).toBe("connected");
    expect(connection_card_state(true, { service: "imap", port: 1143, held_by_bridge: false })).toBe("connected");
  });

  it("reports an error when a port is taken", () => {
    expect(connection_card_state(false, { service: "smtp", port: 1025, held_by_bridge: false })).toBe("error");
  });

  it("reports stopped otherwise", () => {
    expect(connection_card_state(false, null)).toBe("stopped");
  });
});

describe("service_lines", () => {
  it("lists the configured servers with their state", () => {
    expect(service_lines(info, all_running)).toEqual([
      { name: "imap", address: "127.0.0.1:1143", listening: true },
      { name: "smtp", address: "127.0.0.1:1025", listening: true },
      { name: "jmap", address: "127.0.0.1:1080", listening: true },
      { name: "carddav", address: "127.0.0.1:1081", listening: true },
    ]);
  });

  it("shows POP3 only while it runs", () => {
    const names = service_lines(info, { ...all_running, pop3: true }).map((line) => line.name);
    expect(names).toEqual(["imap", "smtp", "pop3", "jmap", "carddav"]);
  });

  it("drops servers that are turned off in settings", () => {
    const names = service_lines({ ...info, jmap_enabled: false, carddav_enabled: false }, all_running).map((line) => line.name);
    expect(names).toEqual(["imap", "smtp"]);
  });

  it("marks stopped servers", () => {
    const lines = service_lines(info, { ...all_running, smtp: false });
    expect(lines.find((line) => line.name === "smtp")?.listening).toBe(false);
  });

  it("falls back to the default ports before the info loads", () => {
    const lines = service_lines(null, all_running);
    expect(lines.map((line) => line.address)).toEqual(["127.0.0.1:1143", "127.0.0.1:1025", "127.0.0.1:1080", "127.0.0.1:1081"]);
  });

  it("uses custom ports", () => {
    expect(service_lines({ ...info, imap_port: 2143 }, all_running)[0].address).toBe("127.0.0.1:2143");
  });
});

describe("latest_client_activity", () => {
  it("returns null when no app has signed in", () => {
    expect(latest_client_activity([])).toBeNull();
    expect(latest_client_activity([{ last_used_at: null, last_client: null }])).toBeNull();
  });

  it("picks the most recent sign-in", () => {
    expect(
      latest_client_activity([
        { last_used_at: 100, last_client: "Thunderbird" },
        { last_used_at: 300, last_client: "Apple Mail" },
        { last_used_at: null, last_client: "Outlook" },
      ]),
    ).toEqual({ client: "Apple Mail", at: 300 });
  });
});

describe("uptime_parts", () => {
  it("splits elapsed time into hours and minutes", () => {
    expect(uptime_parts(0, 3 * 3_600_000 + 25 * 60_000 + 59_000)).toEqual({ hours: 3, minutes: 25 });
  });

  it("never goes negative", () => {
    expect(uptime_parts(10_000, 0)).toEqual({ hours: 0, minutes: 0 });
  });
});
