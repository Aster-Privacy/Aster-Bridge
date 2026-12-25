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

import { type KeyboardEvent, useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import { Button, ModalActions, ModalBody } from "@aster/ui";
import { AiDialog, SETTLE_MS } from "@/ai_dialog";
import * as api from "@/api";
import type { AiRequest } from "@/api";
import { format_countdown } from "@/guard_pending_panel";
import { is_problem, next_request, people_label, people_to_name, request_inbox, seconds_left, sentence_part } from "@/lib/ai_apps";
import { listen_tauri } from "@/lib/tauri_events";

const RECHECK_AFTER_MS = 1000;

export interface AiRequests {
  waiting: AiRequest[];
  current: AiRequest | null;
  received_at: number;
  review: () => void;
  put_off: () => void;
  drop: (id: string) => void;
  refresh: () => Promise<void>;
}

export function use_ai_requests(): AiRequests {
  const [received, set_received] = useState<{ waiting: AiRequest[]; at: number }>({ waiting: [], at: 0 });
  const [later, set_later] = useState<ReadonlySet<string>>(new Set());

  const [opened, set_opened] = useState<ReadonlySet<string>>(new Set());

  const [inbox] = useState(() => request_inbox());

  const receive = useCallback((waiting: AiRequest[]) => set_received({ waiting, at: Date.now() }), []);

  const drop = useCallback((id: string) => {
    set_received(({ waiting, at }) => ({ waiting: waiting.filter((request) => request.id !== id), at }));
  }, []);

  const refresh = useCallback(async () => {
    const answered = inbox.refresh_started();
    const answer = await api.ai_apps_request<{ waiting: AiRequest[] }>({ do: "waiting" }).catch(() => undefined);
    if (answer === undefined || is_problem(answer)) return;
    const waiting = answered(answer.waiting);
    if (waiting) receive(waiting);
  }, [inbox, receive]);

  useEffect(() => {
    const subscription = listen_tauri<AiRequest[]>("ai_requests", (event) => receive(inbox.event(event.payload)));
    subscription.ready.then(refresh, () => undefined);
    return subscription.unlisten;
  }, [inbox, receive, refresh]);

  const { waiting, at } = received;
  return {
    waiting,
    current: next_request(waiting, later, opened),
    received_at: at,
    review: () => {
      set_opened(new Set(waiting.map((request) => request.id)));
      set_later(new Set());
    },
    put_off: () => set_later(new Set(waiting.map((request) => request.id))),
    drop,
    refresh,
  };
}

const ignore_held_enter = (event: KeyboardEvent) => {
  if (event.repeat && event.key === "Enter") event.preventDefault();
};

const END_MARGIN_PX = 2;

function RequestMessage({ body }: { body: string }) {
  const { t } = useTranslation();
  const box = useRef<HTMLDivElement>(null);
  const [is_long, set_is_long] = useState(false);
  const [has_more, set_has_more] = useState(false);

  const look = useCallback(() => {
    const element = box.current;
    if (!element) return;
    const hidden = element.scrollHeight - element.clientHeight;
    set_is_long(hidden > END_MARGIN_PX);
    set_has_more(hidden - element.scrollTop > END_MARGIN_PX);
  }, []);

  useLayoutEffect(() => {
    if (box.current) box.current.scrollTop = 0;
    look();
    if (!box.current || typeof ResizeObserver === "undefined") return;
    const observer = new ResizeObserver(look);
    observer.observe(box.current);
    return () => observer.disconnect();
  }, [body, look]);

  return (
    <>
      <div aria-label={t("ai_message")} className="ai_message" data-more={has_more} onScroll={look} ref={box} role="region" tabIndex={0}>
        {body}
      </div>
      {is_long && <p className="ai_message_more" data-more={has_more}>{t("ai_more_below")}</p>}
    </>
  );
}

export function AiRequestDialog({ requests, on_error, on_later }: { requests: AiRequests; on_error: (message: string) => void; on_later: (message: string) => void }) {
  const { t } = useTranslation();
  const { waiting, current, received_at, put_off, drop, refresh } = requests;
  const last = useRef<AiRequest | null>(null);
  if (current) last.current = current;
  const shown = current ?? last.current;
  const shown_id = shown?.id;

  const [now, set_now] = useState(() => Date.now());
  const [settled_id, set_settled_id] = useState<string | null>(null);
  const [answering, set_answering] = useState(false);
  const is_open = current !== null;
  const settled = is_open && settled_id === shown_id;

  useEffect(() => {
    set_settled_id(null);
    if (!is_open || shown_id === undefined) return;
    const timer = setTimeout(() => set_settled_id(shown_id), SETTLE_MS);
    return () => clearTimeout(timer);
  }, [is_open, shown_id]);

  useEffect(() => {
    if (!is_open) return;
    set_now(Date.now());
    const timer = setInterval(() => set_now(Date.now()), 1000);
    return () => clearInterval(timer);
  }, [is_open]);

  const left = shown ? seconds_left(shown, received_at, now) : 0;
  useEffect(() => {
    if (!is_open || left !== 0 || shown_id === undefined) return;
    drop(shown_id);
    window.setTimeout(refresh, RECHECK_AFTER_MS);
  }, [drop, is_open, left, refresh, shown_id]);

  const always = useMemo(() => (shown ? people_label(shown.people) : null), [shown]);
  if (!shown) return null;

  const answer = async (yes: boolean, always_allow: boolean) => {
    if (!settled || answering) return;
    set_answering(true);
    try {
      const result = await api.ai_apps_request({ do: "answer", id: shown.id, yes, always: always_allow });
      if (is_problem(result)) on_error(result.problem.text);
    } catch {
      on_error(t("ai_change_failed"));
    }
    await refresh();
    set_answering(false);
  };

  const later = () => {
    put_off();
    on_later(t("ai_put_off"));
  };

  const locked = !settled || answering;
  const names = people_to_name(shown.people, shown.fields);
  return (
    <AiDialog
      app={shown.app}
      close_on_overlay={false}
      on_close={later}
      open={is_open}
      shown={shown.id}
      size="lg"
      title={t("ai_wish", { app: shown.app, wish: sentence_part(shown.title) })}
    >
      <ModalBody>
        <dl className="ai_details">
          {shown.fields.map(([name, value], index) => (
            <div key={`${name}-${index}`}>
              <dt>{name}</dt>
              <dd>{value}</dd>
            </div>
          ))}
          {names !== null && (
            <div>
              <dt>{t("ai_always_allow_row")}</dt>
              <dd>{names}</dd>
            </div>
          )}
        </dl>
        {shown.body !== null && <RequestMessage body={shown.body} />}
      </ModalBody>
      <div className="flex flex-wrap items-center justify-between gap-x-4 gap-y-3">
        <p className="text-[13px] tabular-nums text-txt-muted">
          {t("ai_time_left", { time: format_countdown(left) })}
          {waiting.length > 1 && `. ${t("ai_more_waiting", { total: waiting.length - 1 })}`}
        </p>
        <ModalActions>
          <Button disabled={locked} onClick={() => answer(false, false)} size="md" variant="ghost">{t("ai_decline")}</Button>
          {always && (
            <Button className="min-w-0" disabled={locked} onKeyDown={ignore_held_enter} onClick={() => answer(true, true)} size="md" variant="secondary">
              <span className="whitespace-normal break-words min-w-0" title={shown.people.join(", ")}>{t(always.key, always.params)}</span>
            </Button>
          )}
          <Button disabled={locked} onKeyDown={ignore_held_enter} onClick={() => answer(true, false)} size="md">{t("ai_approve")}</Button>
        </ModalActions>
      </div>
    </AiDialog>
  );
}
