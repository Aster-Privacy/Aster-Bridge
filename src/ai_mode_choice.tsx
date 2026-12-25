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

import { type KeyboardEvent, useRef } from "react";
import { useTranslation } from "react-i18next";
import type { AiMode } from "@/api";
import { MODES, mode_key, mode_line_key } from "@/lib/ai_apps";

const STEPS: Readonly<Record<string, number>> = { ArrowDown: 1, ArrowRight: 1, ArrowUp: -1, ArrowLeft: -1 };

export function AiModeChoice({ label, value, on_change }: { label: string; value: AiMode; on_change: (mode: AiMode) => void }) {
  const { t } = useTranslation();
  const options = useRef<(HTMLButtonElement | null)[]>([]);

  const move = (event: KeyboardEvent, from: number) => {
    const step = STEPS[event.key];
    if (step === undefined) return;
    event.preventDefault();
    const next = (from + step + MODES.length) % MODES.length;
    on_change(MODES[next]);
    options.current[next]?.focus();
  };

  return (
    <div aria-label={label} className="space-y-2" role="radiogroup">
      {MODES.map((mode, index) => (
        <button
          aria-checked={value === mode}
          className="ai_option"
          key={mode}
          onClick={() => on_change(mode)}
          onKeyDown={(event) => move(event, index)}
          ref={(option) => {
            options.current[index] = option;
          }}
          role="radio"
          tabIndex={value === mode ? 0 : -1}
          type="button"
        >
          <span aria-hidden="true" className="ai_option_dot" />
          <span className="min-w-0">
            <span className="block text-sm font-medium text-txt-primary">{t(mode_key(mode))}</span>
            <span className="mt-0.5 block text-[13px] leading-snug text-txt-muted">{t(mode_line_key(mode))}</span>
          </span>
        </button>
      ))}
    </div>
  );
}
