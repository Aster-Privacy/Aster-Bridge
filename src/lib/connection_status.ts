// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Aster Communications Inc.

import type { BridgeServices, ConnectionInfo, PortConflict } from "@/api";

export type ConnectionCardState = "connected" | "stopped" | "error";

export type ServiceName = keyof BridgeServices;

export interface ServiceLine {
  name: ServiceName;
  address: string;
  listening: boolean;
}

export interface ClientActivity {
  client: string | null;
  at: number;
}

export function connection_card_state(running: boolean, port_conflict: PortConflict | null): ConnectionCardState {
  if (running) return "connected";
  return port_conflict ? "error" : "stopped";
}

export function service_lines(info: ConnectionInfo | null, services: BridgeServices): ServiceLine[] {
  const imap_host = info?.imap_host || "127.0.0.1";
  const smtp_host = info?.smtp_host || "127.0.0.1";
  const jmap_host = info?.jmap_host || "127.0.0.1";
  const lines: ServiceLine[] = [
    { name: "imap", address: `${imap_host}:${info?.imap_port || 1143}`, listening: services.imap },
    { name: "smtp", address: `${smtp_host}:${info?.smtp_port || 1025}`, listening: services.smtp },
  ];
  if (services.pop3) {
    lines.push({ name: "pop3", address: `${imap_host}:${info?.pop3_port || 1110}`, listening: true });
  }
  if (info?.jmap_enabled ?? true) {
    lines.push({ name: "jmap", address: `${jmap_host}:${info?.jmap_port || 1080}`, listening: services.jmap });
  }
  if (info?.carddav_enabled ?? true) {
    lines.push({ name: "carddav", address: `127.0.0.1:${info?.carddav_port || 1081}`, listening: services.carddav });
  }
  return lines;
}

export function latest_client_activity(
  passwords: { last_used_at: number | null; last_client: string | null }[],
): ClientActivity | null {
  let latest: ClientActivity | null = null;
  for (const password of passwords) {
    if (password.last_used_at === null) continue;
    if (!latest || password.last_used_at > latest.at) {
      latest = { client: password.last_client, at: password.last_used_at };
    }
  }
  return latest;
}

export function uptime_parts(since: number, now: number): { hours: number; minutes: number } {
  const elapsed = Math.max(0, now - since);
  return {
    hours: Math.floor(elapsed / 3_600_000),
    minutes: Math.floor((elapsed % 3_600_000) / 60_000),
  };
}
