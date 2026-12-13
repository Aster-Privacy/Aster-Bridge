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

import { useState, type ReactNode } from "react";
import { useTranslation } from "react-i18next";
import { Button } from "@aster/ui";
import { BridgeWordmark } from "./bridge_wordmark";
import type { LinkAttention } from "@/lib/link_view";

export function ReconnectingPanel({
  attention,
  busy_indicator,
  on_retry,
  on_link_again,
}: {
  attention: LinkAttention;
  busy_indicator: ReactNode;
  on_retry: () => Promise<void> | void;
  on_link_again: () => void;
}) {
  const { t } = useTranslation();
  const [retrying, set_retrying] = useState(false);

  const retry = async () => {
    set_retrying(true);
    try {
      await on_retry();
    } finally {
      set_retrying(false);
    }
  };

  const title = attention ? t("link_attention_title") : t("link_reconnecting_title");
  const body =
    attention === "keystore"
      ? t("link_attention_keystore")
      : attention === "sign_in"
        ? t("link_attention_sign_in")
        : t("link_reconnecting_body");

  return (
    <div className="fixed inset-0 overflow-y-auto" style={{ backgroundColor: "var(--bg-secondary)" }}>
      <div className="min-h-full flex items-center justify-center px-4 py-8">
        <div className="flex flex-col items-center w-full max-w-sm px-4">
          <div className="flex justify-center">
            <BridgeWordmark size="lg" />
          </div>
          <h1 className="text-xl font-semibold mt-6 text-txt-primary text-center">{title}</h1>
          <p aria-live="polite" role="status" className="text-sm mt-2 leading-relaxed text-txt-tertiary text-center">
            {body}
          </p>
          {!attention && (
            <div className="mt-6">
              {busy_indicator}
            </div>
          )}
          {attention && (
            <Button className="w-full mt-6" size="xl" disabled={retrying} onClick={retry}>
              {t("link_try_again")}
            </Button>
          )}
          <Button className={attention ? "w-full mt-3" : "w-full mt-6"} size="xl" variant="secondary" onClick={on_link_again}>
            {t("link_again")}
          </Button>
          <p className="text-xs mt-2 leading-relaxed text-txt-muted text-center">{t("link_again_hint")}</p>
        </div>
      </div>
    </div>
  );
}
