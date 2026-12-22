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

import { type ReactNode, useEffect, useRef } from "react";
import { Modal } from "@aster/ui";
import { AiAppLogo } from "@/ai_app_logo";
import { next_stop } from "@/lib/focus_stops";

const CAN_FOCUS = "button:not([disabled]), input:not([disabled]), a[href], [tabindex='0']";

export const SETTLE_MS = 400;

export interface AiDialogProps {
  app: string;
  children: ReactNode;
  close_on_overlay?: boolean;
  on_close: () => void;
  open: boolean;
  shown?: string;
  size?: "md" | "lg";
  title: string;
}

const is_on_top = (part: Element | null) => [...document.querySelectorAll(".aster_modal_open")].pop()?.contains(part) ?? false;

export function AiDialog({ app, children, close_on_overlay, on_close, open, shown, size = "md", title }: AiDialogProps) {
  const heading = useRef<HTMLHeadingElement>(null);

  useEffect(() => {
    if (!open) return;
    const before = document.activeElement;
    return () => {
      if (before instanceof HTMLElement) before.focus();
    };
  }, [open]);

  useEffect(() => {
    if (open) heading.current?.focus();
  }, [open, shown, title]);

  useEffect(() => {
    if (open && is_on_top(heading.current) && document.activeElement === document.body) heading.current?.focus();
  });

  useEffect(() => {
    if (!open) return;
    const keep_inside = (event: KeyboardEvent) => {
      const dialog = heading.current?.closest("[role='dialog']");
      if (event.key !== "Tab" || !dialog || !is_on_top(dialog)) return;
      const stops = [...dialog.querySelectorAll<HTMLElement>(CAN_FOCUS)].filter((stop) => stop.tabIndex >= 0);
      const next = next_stop(stops, document.activeElement as HTMLElement | null, event.shiftKey);
      if (stops.length === 0 || next) event.preventDefault();
      next?.focus();
    };
    document.addEventListener("keydown", keep_inside);
    return () => document.removeEventListener("keydown", keep_inside);
  }, [open]);

  return (
    <Modal
      aria-label={title}
      aria-modal="true"
      className="ai_dialog"
      close_on_overlay={close_on_overlay}
      on_close={on_close}
      open={open}
      role="dialog"
      size={size}
    >
      <div className="flex min-w-0 items-center gap-3">
        <AiAppLogo name={app} size={28} />
        <h2 className="min-w-0 break-words text-[17px] font-semibold leading-snug text-txt-primary outline-none" ref={heading} tabIndex={-1}>
          {title}
        </h2>
      </div>
      {children}
    </Modal>
  );
}
