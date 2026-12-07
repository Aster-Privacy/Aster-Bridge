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

export const HEX_COLOR = /^#[0-9a-f]{6}$/i;

export const AVATAR_COLORS = [
  "#1e88e5",
  "#e53935",
  "#43a047",
  "#fb8c00",
  "#8e24aa",
  "#d81b60",
  "#00acc1",
  "#5e35b1",
  "#f4511e",
  "#00897b",
  "#3949ab",
  "#c0ca33",
  "#6d4c41",
  "#039be5",
  "#7cb342",
  "#ff6f00",
] as const;

function hash_utf16(value: string): number {
  let hash = 0;
  for (let i = 0; i < value.length; i++) {
    hash = ((hash << 5) - hash + value.charCodeAt(i)) | 0;
  }
  return hash;
}

export function get_avatar_color(email?: string | null, name?: string | null): string {
  const key = email || name || "?";
  return AVATAR_COLORS[Math.abs(hash_utf16(key)) % AVATAR_COLORS.length];
}

function to_linear(channel: number): number {
  return channel <= 0.03928 ? channel / 12.92 : Math.pow((channel + 0.055) / 1.055, 2.4);
}

export function get_contrast_text(hex: string): "#ffffff" | "#111827" {
  if (!HEX_COLOR.test(hex)) return "#ffffff";
  const r = parseInt(hex.slice(1, 3), 16) / 255;
  const g = parseInt(hex.slice(3, 5), 16) / 255;
  const b = parseInt(hex.slice(5, 7), 16) / 255;
  const luminance = 0.2126 * to_linear(r) + 0.7152 * to_linear(g) + 0.0722 * to_linear(b);
  return luminance > 0.55 ? "#111827" : "#ffffff";
}

function first_grapheme(value: string, locale?: string): string {
  const segmenter = (Intl as unknown as {
    Segmenter?: new (l?: string, o?: { granularity: "grapheme" }) => { segment: (v: string) => Iterable<{ segment: string }> };
  }).Segmenter;
  if (typeof segmenter === "function") {
    for (const part of new segmenter(locale, { granularity: "grapheme" }).segment(value)) return part.segment;
    return "";
  }
  return Array.from(value)[0] || "";
}

export function get_initials(name?: string | null, email?: string | null): string {
  const locale = typeof document === "undefined" ? undefined : document.documentElement.lang || undefined;
  const words = (name || "").trim().split(/\s+/).filter(Boolean);
  if (words.length >= 2) {
    return (first_grapheme(words[0], locale) + first_grapheme(words[words.length - 1], locale)).toLocaleUpperCase(locale);
  }
  if (words.length === 1) return first_grapheme(words[0], locale).toLocaleUpperCase(locale);
  const local_part = (email || "").trim().split("@")[0];
  return local_part ? first_grapheme(local_part, locale).toLocaleUpperCase(locale) : "?";
}
