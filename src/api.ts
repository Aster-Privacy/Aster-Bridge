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

import { link_attention_from_status, type LinkAttention } from "@/lib/link_view";
import type { DisplayAddressPreference } from "@/lib/display_address";
import type { TlsTrustResult, TlsTrustStatus } from "@/lib/tls_trust";

export type { TlsTrustResult, TlsTrustStatus };

interface AppPassword {
  id: string;
  label: string;
  created_at: string;
  last_used_at: number | null;
  last_client: string | null;
  use_count: number;
}

export interface ImportProgress {
  active: boolean;
  started_at_ms: number;
  updated_at_ms: number;
  imported: number;
  duplicates: number;
}

export interface PortConflict {
  service: string;
  port: number;
  held_by_bridge: boolean;
}

export interface InsecureSignIn {
  protocol: string;
  at: number;
  seq: number;
}

export interface BridgeServices {
  imap: boolean;
  smtp: boolean;
  pop3: boolean;
  jmap: boolean;
  carddav: boolean;
}

export const NO_BRIDGE_SERVICES: BridgeServices = { imap: false, smtp: false, pop3: false, jmap: false, carddav: false };

export interface BridgeState {
  enrolled: boolean;
  email: string | null;
  running: boolean;
  services: BridgeServices;
  passwords: AppPassword[];
  display_name: string | null;
  profile_picture: string | null;
  profile_color: string | null;
  plan_code: string | null;
  has_bridge_access: boolean;
  plan_info_loaded: boolean;
  import_progress: ImportProgress | null;
  port_conflict: PortConflict | null;
  insecure_sign_in: InsecureSignIn | null;
  unverified_recipient_keys: string[];
  update_required: boolean;
  guard_pending: GuardPending | null;
  sign_in_again: boolean;
  linked: boolean;
  reconnecting: boolean;
  link_attention: LinkAttention;
}

export interface GuardPending {
  activates_at: string | null;
}

export type SetupConfirmation = "confirmed" | "expired" | "pending" | "activation_pending" | "denied";

export function guard_pending_from_status(status: {
  connected: boolean;
  activates_at?: string | null;
  activation_pending?: boolean;
}): GuardPending | null {
  if (status.connected) return null;
  if (status.activates_at) return { activates_at: status.activates_at };
  if (status.activation_pending) return { activates_at: null };
  return null;
}

export function setup_confirmation_from(result: { status: string; done: boolean }): SetupConfirmation {
  if (result.status === "confirmed" && result.done) return "confirmed";
  if (result.status === "activation_pending") return "activation_pending";
  if (result.status === "denied") return "denied";
  if (result.status === "expired") return "expired";
  return "pending";
}

export function requires_bridge_update(error: unknown): boolean {
  const message = error instanceof Error ? error.message : error;
  return typeof message === "string" && message.startsWith("client_upgrade_required:");
}

export function kept_previous_data(error: unknown): boolean {
  return (error instanceof Error ? error.message : error) === "user_data_not_cleared";
}

async function tauri_invoke<T>(
  cmd: string,
  args?: Record<string, unknown>,
): Promise<T> {
  const { invoke } = await import("@tauri-apps/api/core");
  return invoke<T>(cmd, args);
}

export async function get_bridge_state(): Promise<BridgeState> {
  const status = await tauri_invoke<{
    connected: boolean;
    email: string;
    imap_running: boolean;
    smtp_running: boolean;
    jmap_running: boolean;
    pop3_running: boolean;
    carddav_running: boolean;
    display_name: string | null;
    profile_picture: string | null;
    profile_color: string | null;
    plan_code: string | null;
    has_bridge_access: boolean;
    plan_info_loaded: boolean;
    import_progress: ImportProgress | null;
    port_conflict: PortConflict | null;
    insecure_sign_in: InsecureSignIn | null;
    unverified_recipient_keys?: string[];
    update_required?: boolean;
    activates_at?: string | null;
    activation_pending?: boolean;
    sign_in_again?: boolean;
    linked?: boolean;
    reconnecting?: boolean;
    link_attention?: string | null;
  }>("get_bridge_status");

  let passwords: AppPassword[] = [];
  if (status.connected) {
    try {
      passwords = await tauri_invoke<AppPassword[]>("get_app_passwords");
    } catch {
      passwords = [];
    }
  }

  return {
    enrolled: status.connected,
    email: status.email || null,
    running: status.imap_running || status.smtp_running || (status.jmap_running ?? false) || (status.pop3_running ?? false) || (status.carddav_running ?? false),
    services: {
      imap: status.imap_running,
      smtp: status.smtp_running,
      pop3: status.pop3_running ?? false,
      jmap: status.jmap_running ?? false,
      carddav: status.carddav_running ?? false,
    },
    passwords,
    display_name: status.display_name,
    profile_picture: status.profile_picture,
    profile_color: status.profile_color,
    plan_code: status.plan_code,
    has_bridge_access: status.has_bridge_access,
    plan_info_loaded: status.plan_info_loaded ?? false,
    import_progress: status.import_progress ?? null,
    port_conflict: status.port_conflict ?? null,
    insecure_sign_in: status.insecure_sign_in ?? null,
    unverified_recipient_keys: status.unverified_recipient_keys ?? [],
    update_required: status.update_required ?? false,
    guard_pending: guard_pending_from_status(status),
    sign_in_again: status.sign_in_again ?? false,
    linked: status.linked ?? status.connected,
    reconnecting: status.reconnecting ?? false,
    link_attention: link_attention_from_status(status.link_attention),
  };
}

export interface UserPreferences {
  theme: string | null;
  color_theme: string | null;
  accent_color: string | null;
  accent_color_hover: string | null;
  custom_theme_seed: string | null;
  custom_theme_overrides: Record<string, string>;
  font_choice: string | null;
  font_size_scale: number | string | null;
  reduce_motion: boolean | null;
  compact_mode: boolean | null;
  high_contrast: boolean | null;
  reduce_transparency: boolean | null;
  link_underlines: boolean | null;
  dyslexia_font: boolean | null;
  text_spacing: boolean | null;
  color_vision_mode: string | null;
  toast_position: string | null;
}

export async function get_user_preferences(): Promise<UserPreferences> {
  return tauri_invoke<UserPreferences>("get_user_preferences");
}

export interface SetupCode {
  code: string;
  expires_in: number;
  device_fingerprint: string;
}

export async function get_setup_code(): Promise<SetupCode> {
  return tauri_invoke<SetupCode>("get_setup_code");
}

export async function check_setup_confirmation(): Promise<SetupConfirmation> {
  const result = await tauri_invoke<{ status: string; done: boolean }>(
    "check_setup_status",
  );
  return setup_confirmation_from(result);
}

export async function finish_work(): Promise<boolean> {
  return tauri_invoke("finish_work");
}

export async function start_bridge(): Promise<void> {
  return tauri_invoke("start_bridge");
}

export async function restart_bridge(): Promise<void> {
  return tauri_invoke("restart_bridge");
}

export async function use_alternate_ports(): Promise<void> {
  return tauri_invoke("use_alternate_ports");
}

export async function stop_bridge(): Promise<void> {
  return tauri_invoke("stop_bridge");
}

export async function retry_restore(): Promise<boolean> {
  return tauri_invoke<boolean>("retry_restore");
}

export async function sign_out(): Promise<void> {
  return tauri_invoke("sign_out");
}

export async function reset_bridge_data(): Promise<void> {
  return tauri_invoke("reset_bridge_data");
}

export async function refresh_plan_info(): Promise<void> {
  return tauri_invoke("refresh_plan_info");
}

export async function generate_app_password(label: string): Promise<string> {
  return tauri_invoke<string>("generate_app_password", { label });
}

export async function delete_app_password(id: string): Promise<void> {
  return tauri_invoke("delete_app_password", { id });
}

export interface ConnectionInfo {
  imap_host: string;
  imap_port: number;
  smtp_host: string;
  smtp_port: number;
  jmap_host: string;
  jmap_port: number;
  jmap_url: string;
  jmap_enabled: boolean;
  tls_enabled: boolean;
  imap_implicit_tls_port: number;
  smtp_implicit_tls_port: number;
  jmap_https_enabled: boolean;
  pop3_port: number;
  pop3s_port: number;
  carddav_port: number;
  carddav_url: string;
  caldav_url: string;
  carddav_enabled: boolean;
  carddav_https_enabled: boolean;
}

export async function get_connection_info(): Promise<ConnectionInfo> {
  return tauri_invoke<ConnectionInfo>("get_connection_info");
}

export interface TlsInfo {
  tls_enabled: boolean;
  fingerprint_sha256: string | null;
  cert_path: string;
  imap_implicit_tls_port: number;
  smtp_implicit_tls_port: number;
  jmap_https_enabled: boolean;
}

export async function get_tls_info(): Promise<TlsInfo> {
  return tauri_invoke<TlsInfo>("get_tls_info");
}

export async function set_tls_enabled(enabled: boolean): Promise<void> {
  return tauri_invoke("set_tls_enabled", { enabled });
}

export async function update_connection_settings(imap_port: number, smtp_port: number): Promise<void> {
  return tauri_invoke("update_connection_settings", { imap_port, smtp_port });
}

export async function get_data_directory(): Promise<string> {
  return tauri_invoke<string>("get_data_directory");
}

export async function open_data_directory(): Promise<void> {
  return tauri_invoke("open_data_directory");
}

export interface ServiceSettings {
  service_mode: boolean;
  autostart: boolean;
  close_to_tray: boolean;
  require_post_quantum: boolean;
}

export async function set_require_post_quantum(enabled: boolean): Promise<void> {
  return tauri_invoke("set_require_post_quantum", { enabled });
}

export async function get_service_settings(): Promise<ServiceSettings> {
  return tauri_invoke<ServiceSettings>("get_service_settings");
}

export async function set_service_mode(enabled: boolean): Promise<void> {
  return tauri_invoke("set_service_mode", { enabled });
}

export async function get_full_mail_history(): Promise<boolean> {
  return tauri_invoke<boolean>("get_full_mail_history");
}

export async function set_full_mail_history(enabled: boolean): Promise<void> {
  return tauri_invoke("set_full_mail_history", { enabled });
}

export interface HistoryProgress {
  indexed: number;
  total: number;
  active: boolean;
}

export async function get_autostart_enabled(): Promise<boolean> {
  const s = await get_service_settings();
  return s.autostart;
}

export async function set_autostart_enabled(enabled: boolean): Promise<boolean> {
  return tauri_invoke<boolean>("set_autostart", { enabled });
}

export async function set_close_to_tray(enabled: boolean): Promise<void> {
  return tauri_invoke("set_close_to_tray", { enabled });
}

export interface WebkitSandboxStatus {
  enabled: boolean;
  reason: string;
}

export async function webkit_sandbox_status(): Promise<WebkitSandboxStatus> {
  return tauri_invoke<WebkitSandboxStatus>("webkit_sandbox_status");
}

export interface ProvisionBundle {
  password_id: string;
  email: string;
  app_password: string;
  label: string;
  imap_host: string;
  imap_port: number;
  smtp_host: string;
  smtp_port: number;
  jmap_host: string;
  jmap_port: number;
  jmap_url: string;
  jmap_enabled: boolean;
  carddav_port: number;
  carddav_url: string;
  caldav_url: string;
  carddav_enabled: boolean;
}

export async function provision_bundle(label: string): Promise<ProvisionBundle> {
  return tauri_invoke<ProvisionBundle>("provision_bundle", { label });
}

export async function take_pending_deep_link(): Promise<string | null> {
  return tauri_invoke<string | null>("take_pending_deep_link");
}

const ALLOWED_OPEN_SCHEMES = ["https:", "http:", "mailto:"];

export async function open_url(url: string): Promise<void> {
  let parsed: URL;
  try {
    parsed = new URL(url);
  } catch {
    throw new Error("refusing to open malformed url");
  }
  if (!ALLOWED_OPEN_SCHEMES.includes(parsed.protocol)) {
    throw new Error(`refusing to open url with scheme ${parsed.protocol}`);
  }
  const { open } = await import("@tauri-apps/plugin-shell");
  await open(parsed.toString());
}

export async function dismiss_insecure_sign_in(seq: number): Promise<void> {
  return tauri_invoke("dismiss_insecure_sign_in", { seq });
}

export async function dismiss_unverified_recipient_keys(shown: string[]): Promise<void> {
  return tauri_invoke("dismiss_unverified_recipient_keys", { shown });
}

export async function trigger_sync(): Promise<void> {
  return tauri_invoke("trigger_sync");
}

export interface RecipientKeyResult {
  accepted: boolean;
  fingerprint: string | null;
  retired: boolean;
}

export interface RecipientKeyShown {
  fingerprint: string | null;
  previously_retired: boolean;
}

export async function recipient_key_fingerprint(address: string): Promise<RecipientKeyShown> {
  return tauri_invoke("recipient_key_fingerprint", { address });
}

export async function accept_recipient_key(address: string, fingerprint: string): Promise<RecipientKeyResult> {
  return tauri_invoke("accept_recipient_key", { address, fingerprint });
}

export async function repair_cache(): Promise<void> {
  return tauri_invoke("repair_cache");
}

export async function get_recent_logs(): Promise<string[]> {
  return tauri_invoke<string[]>("get_recent_logs");
}

export async function copy_diagnostic_bundle(): Promise<string> {
  return tauri_invoke<string>("copy_diagnostic_bundle");
}

export interface OutboxItem {
  id: number;
  envelope_from: string;
  envelope_to: string;
  queued_at: number;
  attempts: number;
  last_attempt_at: number | null;
  last_error: string | null;
  status: string;
  subject: string | null;
  size: number;
}

export async function outbox_list(): Promise<OutboxItem[]> {
  return tauri_invoke<OutboxItem[]>("outbox_list");
}

export async function outbox_count(): Promise<number> {
  return tauri_invoke<number>("outbox_count");
}

export async function outbox_retry_now(id: number, had_failed: boolean): Promise<void> {
  return tauri_invoke("outbox_retry_now", { id, had_failed });
}

export async function open_tls_cert(): Promise<void> {
  return tauri_invoke("open_tls_cert");
}

export async function get_tls_trust_status(): Promise<TlsTrustStatus> {
  return tauri_invoke<TlsTrustStatus>("get_tls_trust_status");
}

export async function trust_tls_cert(): Promise<TlsTrustResult> {
  return tauri_invoke<TlsTrustResult>("trust_tls_cert");
}

export interface SendIdentity {
  address: string;
  kind: "primary" | "alias" | "custom_domain";
  display_name: string | null;
  enabled: boolean;
  sending_disabled: boolean;
  sender_id: string;
}

export async function list_send_identities(): Promise<SendIdentity[]> {
  return tauri_invoke<SendIdentity[]>("list_send_identities");
}

export async function get_display_address(): Promise<DisplayAddressPreference> {
  return tauri_invoke<DisplayAddressPreference>("get_display_address");
}

export async function get_default_sender(): Promise<string | null> {
  return tauri_invoke<string | null>("get_default_sender");
}

export async function set_default_sender(sender_id: string | null): Promise<void> {
  return tauri_invoke("set_default_sender", { sender_id });
}

export type BuiltinTagMode = "auto" | "label" | "off";

export interface BuiltinTagSlot {
  slot: number;
  mode: BuiltinTagMode;
  chosen_token: string | null;
  matched_token: string | null;
}

export interface BuiltinTagSlots {
  slots: BuiltinTagSlot[];
  labels: { tag_token: string; name: string }[];
}

export async function get_builtin_tag_slots(): Promise<BuiltinTagSlots> {
  return tauri_invoke<BuiltinTagSlots>("get_builtin_tag_slots");
}

export async function create_builtin_tag_label(slot: number, name: string): Promise<BuiltinTagSlots> {
  return tauri_invoke<BuiltinTagSlots>("create_builtin_tag_label", { slot, name });
}

export async function set_builtin_tag_slot(slot: number, mode: BuiltinTagMode, tag_token: string | null): Promise<BuiltinTagSlots> {
  return tauri_invoke<BuiltinTagSlots>("set_builtin_tag_slot", { slot, mode, tag_token });
}

export type AiMode = "read_only" | "ask" | "automatic";

export type AiAbility = "read" | "write" | "organize" | "attachments" | "people" | "rules";

export interface AiApp {
  id: string;
  name: string;
  mode: AiMode;
  abilities: AiAbility[];
  created_at: number;
  last_used_at: number | null;
  always_allowed: string[];
  set_up?: boolean | null;
}

export type AiBlockKind = "sender" | "folder" | "label";

export interface AiBlock {
  id: number;
  kind: AiBlockKind;
  value: string;
  name: string;
  app_id: string | null;
  app: string | null;
}

export interface AiAppsOverview {
  on: boolean;
  running: boolean;
  door_failed?: boolean;
  hides_codes: boolean;
  introduced: boolean;
  waiting?: number;
  apps: AiApp[];
  blocks: AiBlock[];
}

export interface AiProblem {
  problem: { code: string; text: string };
}

export interface KnownAiApp {
  id: string;
  name: string;
  also: string[];
  found: boolean;
}

export interface AiConnected {
  app: AiApp;
  again: boolean;
  added: boolean;
  paste: string | null;
  running: boolean;
  door_failed?: boolean;
}

export interface AiEvent {
  seq: number;
  at: number;
  app: string;
  action: string;
  items: number;
  outcome: string;
  answered_in: "ai_app" | "bridge" | null;
}

export interface AiRequest {
  id: string;
  app_id: string;
  app: string;
  title: string;
  fields: [string, string][];
  body: string | null;
  people: string[];
  seconds_left: number;
  in_app: boolean;
}

export type AiAppsRequest =
  | { do: "overview" | "turn_on" | "turn_off" | "waiting" | "introduced" }
  | { do: "set_access"; app: string; mode?: AiMode; on?: AiAbility[]; off?: AiAbility[] }
  | { do: "forget"; app: string; address: string }
  | { do: "block"; kind: AiBlockKind; value: string; app?: string }
  | { do: "unblock"; id: number }
  | { do: "hide_codes"; on: boolean }
  | { do: "activity"; since: number; after: number; limit: number }
  | { do: "answer"; id: string; yes: boolean; always: boolean };

export async function ai_apps_request<T>(request: AiAppsRequest): Promise<T | AiProblem> {
  return tauri_invoke<T | AiProblem>("ai_apps_request", { request });
}

export async function ai_apps_known(): Promise<KnownAiApp[]> {
  return tauri_invoke<KnownAiApp[]>("ai_apps_known");
}

export async function ai_apps_connect(name: string, mode: AiMode | null, replace: boolean): Promise<AiConnected | AiProblem> {
  return tauri_invoke<AiConnected | AiProblem>("ai_apps_connect", { name, mode, replace });
}

export async function ai_apps_disconnect(id: string): Promise<{ removed: boolean; left: string[] } | AiProblem> {
  return tauri_invoke<{ removed: boolean; left: string[] } | AiProblem>("ai_apps_disconnect", { id });
}
