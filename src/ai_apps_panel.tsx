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

import { useCallback, useEffect, useState } from "react";
import type { FormEvent } from "react";
import { useTranslation } from "react-i18next";
import {
  Button,
  IslandEmpty,
  IslandRow,
  IslandSection,
  ModalActions,
  ModalBody,
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
  UnderlineTabs,
} from "@aster/ui";
import { AiAppLogo } from "@/ai_app_logo";
import { ConfirmActions, StaleLine } from "@/ai_apps_parts";
import { AiDialog, SETTLE_MS } from "@/ai_dialog";
import { AiModeChoice } from "@/ai_mode_choice";
import * as api from "@/api";
import type { AiApp, AiAppsOverview, AiAppsRequest, AiBlockKind, AiConnected, AiEvent, AiMode, KnownAiApp } from "@/api";
import type { AiRequests } from "@/ai_request_dialog";
import {
  ABILITIES,
  MODES,
  ability_change,
  ability_key,
  action_key,
  activity_answer,
  allowed_people_key,
  answered_key,
  apps_to_connect,
  is_looser,
  is_problem,
  type AiAppsPage,
  items_label,
  mode_key,
  mode_line_key,
  mode_to_offer,
  next_misses,
  outcome_key,
  real_name,
  request_inbox,
  sentence_part,
  unreachable_key,
} from "@/lib/ai_apps";
import { startup_problem } from "@/lib/autostart";

const REFRESH_MS = 4000;
const LOG_DAYS = 90;
const LOG_LINES = 300;
const FIELD = "bridge_field flex-1 min-w-0 h-9 px-3 text-[15px] text-txt-primary placeholder-txt-muted focus:outline-none";

export interface AiAppsTools {
  toast: (message: string, type?: "info" | "success" | "error", duration?: number) => void;
  copy: (text: string) => Promise<void>;
  relative_time: (unix_seconds: number) => string;
}

export interface AiAppsView {
  page: AiAppsPage;
  app: string | null;
}
type Change = (request: AiAppsRequest) => Promise<boolean>;

function use_refresh(refresh: () => Promise<void>) {
  useEffect(() => {
    void refresh();
    const timer = setInterval(() => {
      if (document.visibilityState === "visible") void refresh();
    }, REFRESH_MS);
    return () => clearInterval(timer);
  }, [refresh]);
}

function StartupOffer({ tools }: { tools: AiAppsTools }) {
  const { t } = useTranslation();
  const [offered, set_offered] = useState(false);
  const [checked, set_checked] = useState(false);
  const [busy, set_busy] = useState(false);

  useEffect(() => {
    let is_open = true;
    api.get_autostart_enabled()
      .then((enabled) => { if (is_open) set_offered(!enabled); })
      .catch(() => undefined);
    return () => { is_open = false; };
  }, []);

  const change = async (wanted: boolean) => {
    set_checked(wanted);
    set_busy(true);
    try {
      const enabled = await api.set_autostart_enabled(wanted);
      set_checked(enabled);
      tools.toast(t(enabled ? "toast_autolaunch_enabled" : "toast_autolaunch_disabled"), "success");
    } catch (error) {
      set_checked(!wanted);
      const failure = startup_problem(error, navigator.userAgent.includes("Windows"));
      tools.toast(t(failure.key), failure.type, failure.duration);
    }
    set_busy(false);
  };

  if (!offered) return null;
  return (
    <IslandSection className="mt-4" divided>
      <IslandRow
        description={t("ai_startup_hint")}
        label={t("launch_on_startup")}
        toggle={{ checked, on_change: change, disabled: busy, aria_label: t("launch_on_startup") }}
      />
    </IslandSection>
  );
}

function ConnectDialog({ app, apps, introduced, on, tools, on_close }: { app: string | null; apps: AiAppsOverview["apps"]; introduced: boolean; on: boolean; tools: AiAppsTools; on_close: () => void }) {
  const { t } = useTranslation();
  const [name, set_name] = useState("");
  const [picked_mode, set_picked_mode] = useState<AiMode | null>(null);
  const mode = picked_mode ?? mode_to_offer(name, apps);
  const [first_time, set_first_time] = useState(false);
  const [busy, set_busy] = useState(false);
  const [problem, set_problem] = useState<string | null>(null);
  const [connected, set_connected] = useState<AiConnected | null>(null);
  const [moving, set_moving] = useState(false);

  useEffect(() => {
    if (app === null) return;
    set_name(app);
    set_picked_mode(null);
    set_first_time(!introduced);
    set_problem(null);
    set_connected(null);
    set_moving(false);
  }, [app]);

  const connect = async () => {
    set_busy(true);
    set_problem(null);
    try {
      const answer = await api.ai_apps_connect(name, picked_mode, moving);
      if (is_problem(answer) && answer.problem.code === "other_bridge") {
        set_moving(true);
        await new Promise((resolve) => setTimeout(resolve, SETTLE_MS));
      } else if (is_problem(answer)) set_problem(answer.problem.text);
      else {
        set_connected(answer);
        if (first_time) api.ai_apps_request({ do: "introduced" }).catch(() => undefined);
      }
    } catch {
      set_problem(t("ai_change_failed"));
    }
    set_busy(false);
  };

  const copy = async (text: string) => {
    try {
      await tools.copy(text);
      tools.toast(t("copied_to_clipboard"), "success");
    } catch {
      tools.toast(t("failed_to_copy"), "error");
    }
  };

  const close = () => {
    if (!busy) on_close();
  };
  const unreachable = connected && unreachable_key({ on, running: connected.running, door_failed: connected.door_failed });

  return (
    <AiDialog
      app={name}
      on_close={close}
      open={app !== null}
      title={connected ? t(connected.paste ? "ai_connected_paste_title" : "ai_connected_title", { app: connected.app.name }) : t("ai_connect_title", { app: name })}
    >
      {connected ? (
        <>
          <ModalBody>
            <p className="text-[14px] text-txt-secondary">
              {t(connected.paste ? "ai_connected_paste" : "ai_connected_added", { app: connected.app.name })}
            </p>
            {connected.paste && (
              <pre style={{ fontFamily: "var(--font-mono)" }} className="mt-3 max-h-56 overflow-y-auto whitespace-pre-wrap break-words rounded-[var(--aster-radius-item)] bg-[var(--aster-field-bg)] p-3 text-[12px] text-txt-primary">
                {connected.paste}
              </pre>
            )}
            {unreachable && <p className="mt-3 text-[13px] text-txt-muted">{t(unreachable)}</p>}
            <StartupOffer tools={tools} />
          </ModalBody>
          <ModalActions>
            {connected.paste && (
              <Button onClick={() => copy(connected.paste ?? "")} size="md" variant="secondary">{t("copy")}</Button>
            )}
            <Button onClick={on_close} size="md">{t("ai_done")}</Button>
          </ModalActions>
        </>
      ) : (
        <>
          <ModalBody>
            <p className="mb-3 text-sm text-txt-secondary">{t("ai_connect_question")}</p>
            <AiModeChoice label={t("ai_connect_question")} on_change={set_picked_mode} value={mode} />
            {first_time && <p className="mt-3 text-[13px] text-txt-muted">{t("ai_privacy")}</p>}
            {moving && <p className="mt-3 text-[13px] text-txt-secondary" role="alert">{t("ai_connect_move", { app: name })}</p>}
            {problem && <p className="mt-3 text-[13px] text-[var(--color-danger)]" role="alert">{problem}</p>}
          </ModalBody>
          <ConfirmActions busy={busy} on_cancel={close} on_confirm={connect}>{t("ai_connect")}</ConfirmActions>
        </>
      )}
    </AiDialog>
  );
}

export function AppDetails({ app, change, tools, on_back }: { app: AiApp; change: Change; tools: AiAppsTools; on_back: () => void }) {
  const { t } = useTranslation();
  const [asking, set_asking] = useState(false);
  const [busy, set_busy] = useState(false);
  const [looser, set_looser] = useState<AiMode>(app.mode);
  const [confirming, set_confirming] = useState(false);

  const save_mode = (mode: AiMode) => change({ do: "set_access", app: app.id, mode });

  const choose_mode = (mode: AiMode) => {
    if (mode === app.mode) return;
    if (!is_looser(app.mode, mode)) {
      save_mode(mode);
      return;
    }
    set_looser(mode);
    set_confirming(true);
  };

  const loosen = async () => {
    set_busy(true);
    await save_mode(looser);
    set_busy(false);
    set_confirming(false);
  };

  const disconnect = async () => {
    set_busy(true);
    try {
      const answer = await api.ai_apps_disconnect(app.id);
      if (is_problem(answer)) tools.toast(answer.problem.text, "error", 5000);
      else if (answer.left.length > 0) {
        tools.toast(t("ai_disconnected_left", { app: app.name, places: answer.left.join(", ") }), "info", 8000);
      } else tools.toast(t("ai_disconnected", { app: app.name }), "success");
      set_asking(false);
      on_back();
    } catch {
      tools.toast(t("ai_change_failed"), "error");
    }
    set_busy(false);
  };

  return (
    <>
      <div className="mb-6 flex items-center gap-3">
        <Button onClick={on_back} size="sm" variant="secondary">{t("ai_back")}</Button>
        <AiAppLogo name={app.name} size={28} />
        <h2 className="min-w-0 truncate text-[20px] font-semibold text-txt-primary">{app.name}</h2>
      </div>
      <IslandSection className="mb-6" divided>
        <IslandRow
          className="[&>:last-child]:shrink-0"
          description={t(mode_line_key(app.mode))}
          label={t("ai_access")}
          trailing={
            <Select onValueChange={(mode) => choose_mode(mode as AiMode)} value={app.mode}>
              <SelectTrigger aria-label={t("ai_access")} className="w-36 flex-shrink-0">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                {MODES.map((mode) => (
                  <SelectItem className="press_layer" key={mode} value={mode}>{t(mode_key(mode))}</SelectItem>
                ))}
              </SelectContent>
            </Select>
          }
        />
      </IslandSection>
      <IslandSection className="mb-6" divided title={t("ai_abilities")}>
        {ABILITIES.map((ability) => (
          <IslandRow
            key={ability}
            label={t(ability_key(ability))}
            toggle={{
              checked: app.abilities.includes(ability),
              on_change: (on) => change({ do: "set_access", app: app.id, ...ability_change(ability, on) }),
              aria_label: t(ability_key(ability)),
            }}
          />
        ))}
      </IslandSection>
      {app.always_allowed.length > 0 && (
        <IslandSection className="mb-6" description={t(allowed_people_key(app.mode))} divided title={t("ai_always_allowed")}>
          {app.always_allowed.map((address) => (
            <IslandRow
              key={address}
              label={address}
              trailing={
                <Button aria-label={t("ai_remove_item", { item: address })} onClick={() => change({ do: "forget", app: app.id, address })} size="sm" variant="secondary">
                  {t("ai_remove")}
                </Button>
              }
            />
          ))}
        </IslandSection>
      )}
      <IslandSection className="mb-6" divided>
        <IslandRow destructive label={t("ai_disconnect_app", { app: app.name })} on_press={() => set_asking(true)} />
      </IslandSection>
      <AiDialog app={app.name} on_close={() => !busy && set_confirming(false)} open={confirming} title={t("ai_loosen_title", { app: app.name, mode: t(mode_key(looser)) })}>
        <ModalBody>
          <p className="text-sm text-txt-secondary">{t(mode_line_key(looser))}</p>
        </ModalBody>
        <ConfirmActions busy={busy} on_cancel={() => set_confirming(false)} on_confirm={loosen}>{t("ai_loosen")}</ConfirmActions>
      </AiDialog>
      <AiDialog app={app.name} on_close={() => !busy && set_asking(false)} open={asking} title={t("ai_disconnect_app", { app: app.name })}>
        <ModalBody>
          <p className="text-[14px] text-txt-secondary">{t("ai_disconnect_body", { app: app.name })}</p>
        </ModalBody>
        <ConfirmActions busy={busy} destructive on_cancel={() => set_asking(false)} on_confirm={disconnect}>{t("ai_disconnect")}</ConfirmActions>
      </AiDialog>
    </>
  );
}

export function AppsPage({ overview, known, change, tools, on_open, on_connect }: {
  overview: AiAppsOverview;
  known: KnownAiApp[];
  change: Change;
  tools: AiAppsTools;
  on_open: (id: string) => void;
  on_connect: (name: string) => void;
}) {
  const { t } = useTranslation();
  const [other, set_other] = useState("");
  const { apps } = overview;

  const connect_other = (event: FormEvent) => {
    event.preventDefault();
    if (other.trim() === "") return;
    on_connect(real_name(other, known));
    set_other("");
  };

  return (
    <>
      {apps.length === 0 ? (
        <IslandSection className="mb-6">
          <IslandEmpty description={t("ai_empty_body")} title={t("ai_empty_title")} />
        </IslandSection>
      ) : (
        <>
          <IslandSection className="mb-6" divided>
            <IslandRow
              data-search-id="ai_allow"
              description={t(overview.on ? unreachable_key(overview) ?? "ai_allow_on" : "ai_allow_off")}
              label={t("ai_allow_title")}
              toggle={{
                checked: overview.on,
                on_change: (on) => change({ do: on ? "turn_on" : "turn_off" }),
                aria_label: t("ai_allow_title"),
              }}
            />
          </IslandSection>
          <IslandSection className="mb-6" divided title={t("ai_your_apps")}>
            {apps.map((app) => (
              <IslandRow
                chevron
                description={
                  app.set_up === false
                    ? t("ai_app_reconnect")
                    : app.last_used_at === null
                    ? t("ai_app_unused", { mode: t(mode_key(app.mode)) })
                    : t("ai_app_used", { mode: t(mode_key(app.mode)), time: tools.relative_time(app.last_used_at) })
                }
                icon={<AiAppLogo name={app.name} />}
                key={app.id}
                label={app.name}
                on_press={() => on_open(app.id)}
              />
            ))}
          </IslandSection>
        </>
      )}
      <IslandSection className="mb-6" data-search-group="ai_apps" divided title={t("ai_connect_section")}>
        {apps_to_connect(known, overview).map((app) => (
          <IslandRow
            description={app.found ? t("ai_found") : undefined}
            icon={<AiAppLogo name={app.name} />}
            key={app.id}
            label={app.name}
            trailing={<Button aria-label={t("ai_connect_title", { app: app.name })} onClick={() => on_connect(app.name)} size="sm" variant="secondary">{t("ai_connect")}</Button>}
          />
        ))}
        <IslandRow
          data-search-id="ai_connect"
          description={t("ai_other_app_hint")}
          label={t("ai_other_app")}
          layout="stacked"
          trailing={
            <form className="flex w-full gap-2" onSubmit={connect_other}>
              <input
                aria-label={t("ai_other_app_name")}
                className={FIELD}
                maxLength={60}
                onChange={(event) => set_other(event.target.value)}
                placeholder={t("ai_other_app_name")}
                value={other}
              />
              <Button disabled={other.trim() === ""} size="md" type="submit" variant="secondary">{t("ai_connect")}</Button>
            </form>
          }
        />
      </IslandSection>
    </>
  );
}

function ActivityPage({ tools }: { tools: AiAppsTools }) {
  const { t } = useTranslation();
  const [events, set_events] = useState<AiEvent[] | null>(null);
  const [misses, set_misses] = useState(0);

  const refresh = useCallback(async () => {
    const since = Math.floor(Date.now() / 1000) - LOG_DAYS * 86400;
    const request = api.ai_apps_request<{ events: AiEvent[] }>({ do: "activity", since, after: 0, limit: LOG_LINES });
    const latest = activity_answer(await request.catch(() => undefined));
    set_misses((before) => next_misses(before, latest !== null));
    if (latest) set_events(latest);
  }, []);
  use_refresh(refresh);

  if (events === null) {
    return <p className="p-5 text-center text-sm text-txt-muted">{t(misses > 0 ? "ai_activity_failed" : "loading")}</p>;
  }
  return (
    <>
      <StaleLine misses={misses} on_retry={refresh} />
      <IslandSection className="mb-6" data-search-group="ai_activity" divided={events.length > 0} footer={t("ai_activity_footer")}>
        {events.length === 0 && <IslandEmpty description={t("ai_activity_empty_body")} title={t("ai_activity_empty_title")} />}
        {events.map((event) => {
          const outcome = outcome_key(event.outcome);
          const items = items_label(event);
          const answered = answered_key(event);
          const line = t("ai_activity_line", { app: event.app, time: tools.relative_time(event.at) });
          return (
            <IslandRow
              description={answered ? `${line}. ${t(answered)}` : line}
              key={event.seq}
              label={t(action_key(event.action, event.outcome))}
              value={outcome ? t(outcome) : items ? t(items.key, items.params) : undefined}
            />
          );
        })}
      </IslandSection>
    </>
  );
}

export function BlockedPage({ overview, change }: { overview: AiAppsOverview; change: Change }) {
  const { t } = useTranslation();
  const [kind, set_kind] = useState<AiBlockKind>("sender");
  const [value, set_value] = useState("");
  const [busy, set_busy] = useState(false);

  const block = async (event: FormEvent) => {
    event.preventDefault();
    if (value.trim() === "" || busy) return;
    set_busy(true);
    if (await change({ do: "block", kind, value: value.trim() })) set_value("");
    set_busy(false);
  };

  return (
    <>
      <IslandSection className="mb-6" data-search-group="ai_blocked" description={t("ai_block_hint")} title={t("ai_block_section")}>
        <form className="flex items-center gap-2 px-[var(--aster-island-row-pad-x)] py-[var(--aster-island-row-pad-y)]" data-search-id="ai_block" onSubmit={block}>
          <Select onValueChange={(next) => set_kind(next as AiBlockKind)} value={kind}>
            <SelectTrigger aria-label={t("ai_block_kind")} className="w-28 flex-shrink-0">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              {(["sender", "folder", "label"] as const).map((one) => (
                <SelectItem className="press_layer" key={one} value={one}>{t(`ai_block_${one}`)}</SelectItem>
              ))}
            </SelectContent>
          </Select>
          <input
            aria-label={t(`ai_block_${kind}_placeholder`)}
            className={FIELD}
            maxLength={320}
            onChange={(event) => set_value(event.target.value)}
            placeholder={t(`ai_block_${kind}_placeholder`)}
            value={value}
          />
          <Button disabled={value.trim() === ""} is_loading={busy} size="md" type="submit">{t("ai_block")}</Button>
        </form>
      </IslandSection>
      <IslandSection className="mb-6" divided={overview.blocks.length > 0} title={t("ai_blocked_section")}>
        {overview.blocks.length === 0 && <IslandEmpty description={t(overview.hides_codes ? "ai_blocked_empty_codes" : "ai_blocked_empty_body")} title={t("ai_blocked_empty_title")} />}
        {overview.blocks.map((one) => (
          <IslandRow
            description={one.app ? t("ai_blocked_for", { kind: t(`ai_block_${one.kind}`), app: one.app }) : t(`ai_block_${one.kind}`)}
            key={one.id}
            label={one.name}
            trailing={<Button aria-label={t("ai_remove_item", { item: one.name })} onClick={() => change({ do: "unblock", id: one.id })} size="sm" variant="secondary">{t("ai_remove")}</Button>}
          />
        ))}
      </IslandSection>
      <IslandSection className="mb-6" divided>
        <IslandRow
          data-search-id="ai_codes"
          description={t("ai_codes_body")}
          label={t("ai_codes_title")}
          toggle={{
            checked: overview.hides_codes,
            on_change: (on) => change({ do: "hide_codes", on }),
            aria_label: t("ai_codes_toggle"),
          }}
        />
      </IslandSection>
    </>
  );
}

export function AiAppsPanel({ requests, tools, view, on_view }: {
  requests: AiRequests;
  tools: AiAppsTools;
  view: AiAppsView;
  on_view: (view: AiAppsView) => void;
}) {
  const { t } = useTranslation();
  const { page } = view;
  const [overview, set_overview] = useState<AiAppsOverview | null>(null);
  const [misses, set_misses] = useState(0);
  const [known, set_known] = useState<KnownAiApp[]>([]);
  const set_open_app = (app: string | null) => on_view({ page, app });
  const [connecting, set_connecting] = useState<string | null>(null);

  const [inbox] = useState(() => request_inbox<AiAppsOverview | "failed">());
  const refresh = useCallback(async () => {
    const answered = inbox.refresh_started();
    const answer = await api.ai_apps_request<AiAppsOverview>({ do: "overview" }).catch(() => null);
    const latest = answered(answer === null || is_problem(answer) ? "failed" : answer);
    if (latest === null) return;
    set_misses((before) => next_misses(before, latest !== "failed"));
    if (latest !== "failed") set_overview(latest);
  }, [inbox]);
  use_refresh(refresh);

  useEffect(() => {
    api.ai_apps_known().then(set_known, () => set_known([]));
  }, []);

  const change: Change = async (request) => {
    let saved = false;
    try {
      const answer = await api.ai_apps_request(request);
      if (is_problem(answer)) tools.toast(answer.problem.text, "error", 5000);
      else saved = true;
    } catch {
      tools.toast(t("ai_change_failed"), "error");
    }
    await refresh();
    return saved;
  };

  if (overview === null) {
    return misses > 0 ? (
      <div className="p-6 mx-auto max-w-3xl">
        <IslandSection>
          <IslandEmpty action={<Button onClick={refresh} size="sm" variant="secondary">{t("ai_try_again")}</Button>} title={t("ai_load_failed")} />
        </IslandSection>
      </div>
    ) : (
      <p className="p-5 text-center text-sm text-txt-muted">{t("loading")}</p>
    );
  }

  const details = overview.apps.find((app) => app.id === view.app);
  return (
    <div className="p-6 mx-auto max-w-3xl">
      {(details || page !== "activity") && <StaleLine misses={misses} on_retry={refresh} />}
      {details ? (
        <AppDetails app={details} change={change} on_back={() => { set_open_app(null); void refresh(); }} tools={tools} />
      ) : (
        <>
          <h2 className="mb-4 text-[20px] font-semibold text-txt-primary">{t("nav_ai_apps")}</h2>
          <UnderlineTabs
            active={page}
            className="mb-6"
            items={[
              { key: "apps", label: t("ai_tab_apps") },
              { key: "activity", label: t("ai_tab_activity") },
              { key: "blocked", label: t("ai_tab_blocked") },
            ]}
            label={t("nav_ai_apps")}
            on_change={(next) => on_view({ page: next as AiAppsPage, app: null })}
          />
          {requests.waiting.length > 0 && !requests.current && (
            <IslandSection className="mb-6" divided>
              <IslandRow
                description={t("ai_wish", { app: requests.waiting[0].app, wish: sentence_part(requests.waiting[0].title) })}
                label={t("ai_waiting_title")}
                trailing={<Button onClick={requests.review} size="sm">{t("ai_review")}</Button>}
              />
            </IslandSection>
          )}
          {page === "apps" && <AppsPage change={change} known={known} on_connect={set_connecting} on_open={set_open_app} overview={overview} tools={tools} />}
          {page === "activity" && <ActivityPage tools={tools} />}
          {page === "blocked" && <BlockedPage change={change} overview={overview} />}
        </>
      )}
      <ConnectDialog app={connecting} apps={overview.apps} introduced={overview.introduced} on={overview.on} on_close={() => { set_connecting(null); void refresh(); }} tools={tools} />
    </div>
  );
}
