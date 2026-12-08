// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Aster Communications Inc.

import { describe, expect, it } from "vitest";

import {
  AVATAR_COLORS,
  avatar_hash,
  get_avatar_color,
  get_avatar_color_index,
  get_avatar_key,
  get_contrast_text,
  normalize_avatar_input,
} from "./profile_palette";

const SHARED_AVATAR_VECTORS: [string, string, string, number, number][] = [
  ["alice@example.com", "", "alice@example.com", 0x94a4b546, 9],
  ["Alice@Example.COM", "Alice", "alice@example.com", 0x94a4b546, 9],
  ["  alice@example.com\u{a}", "", "alice@example.com", 0x94a4b546, 9],
  ["\u{a0}alice@example.com\u{feff}", "Alice", "alice@example.com", 0x94a4b546, 9],
  ["\u{9}alice@EXAMPLE.com\u{3000}", "", "alice@example.com", 0x94a4b546, 9],
  ["bob@astermail.org", "Bob", "bob@astermail.org", 0x9b9ce9e8, 9],
  ["qa@astermail.org", "", "qa@astermail.org", 0x86be960f, 8],
  ["zoe@example.com", "Zoe", "zoe@example.com", 0x1779ab94, 1],
  ["sher@aster.cx", "", "sher@aster.cx", 0x356e6e57, 3],
  ["noreply@astermail.org", "Aster", "noreply@astermail.org", 0x61c21c2a, 6],
  ["john.doe+newsletter@sub.example.co.uk", "", "john.doe+newsletter@sub.example.co.uk", 0x8774bf94, 8],
  ["user_name-99@domain.io", "", "user_name-99@domain.io", 0x37af5647, 3],
  ["", "Maya Chen", "maya chen", 0x60b951f7, 6],
  ["   ", "  MAYA CHEN ", "maya chen", 0x60b951f7, 6],
  ["", "", "?", 0x3a0cb08e, 3],
  ["\u{9}", " ", "?", 0x3a0cb08e, 3],
  ["", "\u{674e}\u{96f7}", "\u{674e}\u{96f7}", 0x34eb561f, 3],
  ["\u{674e}\u{96f7}@\u{4f8b}\u{5b50}.\u{4e2d}\u{56fd}", "", "\u{674e}\u{96f7}@\u{4f8b}\u{5b50}.\u{4e2d}\u{56fd}", 0x91f72cfa, 9],
  ["", "Jos\u{e9} \u{c1}lvarez", "jos\u{e9} \u{c1}lvarez", 0xe5e94f8b, 14],
  ["\u{d6}D\u{d6}@example.com", "", "\u{d6}d\u{d6}@example.com", 0xab036ed8, 10],
  ["\u{130}stanbul@example.com", "", "\u{130}stanbul@example.com", 0xa0e7939d, 10],
  ["\u{200b}zero@width.com", "", "\u{200b}zero@width.com", 0xb46880e5, 11],
  ["", "\u{1f389}", "\u{1f389}", 0x70d77d09, 7],
  ["", "\u{1f469}\u{200d}\u{1f469}\u{200d}\u{1f467}\u{200d}\u{1f466} family", "\u{1f469}\u{200d}\u{1f469}\u{200d}\u{1f467}\u{200d}\u{1f466} family", 0xbba8ec0d, 11],
  ["x".repeat(1000), "", "x".repeat(1000), 0x07d18165, 0],
  ["\u{1f600}".repeat(300), "Smile", "\u{1f600}".repeat(300), 0x5eae22a5, 5],
];

const EXPECTED_PALETTE = [
  "#1565c0",
  "#c62828",
  "#2e7d32",
  "#b45309",
  "#7b1fa2",
  "#ad1457",
  "#00838f",
  "#512da8",
  "#bf360c",
  "#00796b",
  "#303f9f",
  "#827717",
  "#5d4037",
  "#0277bd",
  "#33691e",
  "#a16207",
];

function contrast_with_white(hex: string): number {
  const channel = (offset: number) => {
    const c = parseInt(hex.slice(offset, offset + 2), 16) / 255;
    return c <= 0.03928 ? c / 12.92 : Math.pow((c + 0.055) / 1.055, 2.4);
  };
  const luminance = 0.2126 * channel(1) + 0.7152 * channel(3) + 0.0722 * channel(5);
  return 1.05 / (luminance + 0.05);
}

describe("profile_palette", () => {
  it("keeps the shared palette order", () => {
    expect([...AVATAR_COLORS]).toEqual(EXPECTED_PALETTE);
  });

  it("gives white text at least 4.5:1 contrast on every swatch", () => {
    for (const hex of AVATAR_COLORS) {
      expect(contrast_with_white(hex)).toBeGreaterThanOrEqual(4.5);
      expect(get_contrast_text(hex)).toBe("#ffffff");
    }
  });

  it("matches the shared key, hash, index and color vectors", () => {
    for (const [email, name, key, hash, index] of SHARED_AVATAR_VECTORS) {
      expect(get_avatar_key(email, name)).toBe(key);
      expect(avatar_hash(key)).toBe(hash);
      expect(get_avatar_color_index(key)).toBe(index);
      expect(get_avatar_color(email, name)).toBe(EXPECTED_PALETTE[index]);
    }
  });

  it("matches the FNV-1a reference values", () => {
    expect(avatar_hash("")).toBe(0x811c9dc5);
    expect(avatar_hash("a")).toBe(0xe40c292c);
    expect(avatar_hash("foobar")).toBe(0xbf9cf968);
  });

  it("hashes a lone surrogate as U+FFFD", () => {
    expect(avatar_hash(String.fromCharCode(0xd800))).toBe(avatar_hash(String.fromCharCode(0xfffd)));
  });

  it("trims and lowercases ASCII only", () => {
    expect(normalize_avatar_input(" " + String.fromCharCode(0xa0) + "Alice@Example.COM" + String.fromCharCode(0xfeff))).toBe(
      "alice@example.com",
    );
    expect(normalize_avatar_input(String.fromCharCode(0xd6) + "D")).toBe(String.fromCharCode(0xd6) + "d");
    expect(normalize_avatar_input(String.fromCharCode(0x200b) + "x")).toBe(String.fromCharCode(0x200b) + "x");
    expect(get_avatar_key("  ", " ")).toBe("?");
  });
});
