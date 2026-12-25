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

import type { ReactNode } from "react";
import { useTranslation } from "react-i18next";
import { Button, ModalActions } from "@aster/ui";

const MISSES_BEFORE_NOTICE = 2;

export function ConfirmActions({ busy, children, destructive, on_cancel, on_confirm }: {
  busy: boolean;
  children: ReactNode;
  destructive?: boolean;
  on_cancel: () => void;
  on_confirm: () => void;
}) {
  const { t } = useTranslation();
  return (
    <ModalActions>
      <Button disabled={busy} onClick={on_cancel} size="md" variant="ghost">{t("cancel")}</Button>
      <Button is_loading={busy} onClick={on_confirm} size="md" variant={destructive ? "destructive" : undefined}>{children}</Button>
    </ModalActions>
  );
}

export function StaleLine({ misses, on_retry }: { misses: number; on_retry: () => void }) {
  const { t } = useTranslation();
  if (misses < MISSES_BEFORE_NOTICE) return null;
  return (
    <div className="mb-4 flex items-center justify-between gap-3" role="alert">
      <p className="min-w-0 text-sm text-txt-secondary">{t("ai_stale")}</p>
      <Button onClick={on_retry} size="sm" variant="secondary">{t("ai_try_again")}</Button>
    </div>
  );
}
