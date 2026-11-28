// SPDX-License-Identifier: AGPL-3.0-or-later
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

import { useTranslation } from "react-i18next";

export const BRIDGE_MARK_SRC = "/bridge_mark.png";

type WordmarkSize = "sm" | "lg";

const SIZE_CLASS: Record<WordmarkSize, string> = { sm: "h-6", lg: "h-9" };

function wordmark_src_set(theme: "light" | "dark", size: WordmarkSize): string {
  const base = `/aster_bridge_logo_${theme}`;
  if (size === "lg") return `${base}@2x.png 1x, ${base}@3x.png 2x`;
  return `${base}.png 1x, ${base}@2x.png 2x, ${base}@3x.png 3x`;
}

export function BridgeWordmark({ size = "sm" }: { size?: WordmarkSize }) {
  const { t } = useTranslation();
  const height = SIZE_CLASS[size];

  return (
    <span className="flex min-w-0 items-center select-none">
      <img
        alt={t("app_name")}
        className={`${height} w-auto max-w-full object-contain object-left dark:hidden`}
        data-logo="wordmark_light"
        decoding="async"
        draggable={false}
        src={`/aster_bridge_logo_light${size === "lg" ? "@2x" : ""}.png`}
        srcSet={wordmark_src_set("light", size)}
      />
      <img
        alt={t("app_name")}
        className={`${height} w-auto max-w-full object-contain object-left hidden dark:block`}
        data-logo="wordmark_dark"
        decoding="async"
        draggable={false}
        src={`/aster_bridge_logo_dark${size === "lg" ? "@2x" : ""}.png`}
        srcSet={wordmark_src_set("dark", size)}
      />
    </span>
  );
}
