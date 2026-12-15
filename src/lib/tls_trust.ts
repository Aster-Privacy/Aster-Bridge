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

export interface TlsTrustStatus {
  supported: boolean;
  trusted: boolean;
}

export interface TlsTrustResult {
  trusted: boolean;
  already_trusted: boolean;
  error: string | null;
}

export type TlsTrustTone = "success" | "error" | "info";

export interface TlsTrustMessage {
  key:
    | "tls_trust_toast_done"
    | "tls_trust_toast_already"
    | "tls_trust_toast_canceled"
    | "tls_trust_toast_unsupported"
    | "tls_trust_toast_not_bridge_cert"
    | "tls_trust_toast_failed";
  tone: TlsTrustTone;
}

export function tls_trust_message(result: TlsTrustResult): TlsTrustMessage {
  if (result.trusted) {
    return result.already_trusted
      ? { key: "tls_trust_toast_already", tone: "info" }
      : { key: "tls_trust_toast_done", tone: "success" };
  }
  switch (result.error) {
    case "canceled":
      return { key: "tls_trust_toast_canceled", tone: "info" };
    case "unsupported":
      return { key: "tls_trust_toast_unsupported", tone: "error" };
    case "not_bridge_cert":
      return { key: "tls_trust_toast_not_bridge_cert", tone: "error" };
    default:
      return { key: "tls_trust_toast_failed", tone: "error" };
  }
}

export function tls_trust_visible(status: TlsTrustStatus | null): boolean {
  return status?.supported === true;
}
