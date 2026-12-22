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

import { type KeyboardEvent, type ReactNode, useEffect, useRef } from "react";
import { Modal } from "@aster/ui";
import { AiAppLogo } from "@/ai_app_logo";

const CAN_FOCUS = "button:not([disabled]), input:not([disabled]), a[href], [tabindex='0']";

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

  const keep_inside = (event: KeyboardEvent<HTMLDivElement>) => {
    if (event.key !== "Tab") return;
    const stops = [...event.currentTarget.querySelectorAll<HTMLElement>(CAN_FOCUS)].filter((stop) => stop.tabIndex >= 0);
    if (stops.length === 0) {
      event.preventDefault();
      return;
    }
    const at = stops.indexOf(document.activeElement as HTMLElement);
    const leaving = event.shiftKey ? at <= 0 : at === stops.length - 1;
    if (!leaving) return;
    event.preventDefault();
    stops[event.shiftKey ? stops.length - 1 : 0].focus();
  };

  return (
    <Modal
      aria-label={title}
      aria-modal="true"
      className="ai_dialog"
      close_on_overlay={close_on_overlay}
      on_close={on_close}
      onKeyDown={keep_inside}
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
