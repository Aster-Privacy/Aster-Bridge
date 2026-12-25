//
// Aster Communications Inc.
//
// Copyright (c) 2026 Aster Communications Inc.
//
// This file is part of this project.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the AGPLv3 as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// AGPLv3 for more details.
//
// You should have received a copy of the AGPLv3
// along with this program. If not, see <https://www.gnu.org/licenses/>.

import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";

interface SignTarget {
  workflow: string;
  step: string;
  bundle: string;
}

const SIGN_TARGETS: SignTarget[] = [
  {
    workflow: ".github/workflows/release.yml",
    step: "Sign every updater bundle with the current and the next updater key",
    bundle: "bundles/linux-x64/app.AppImage",
  },
  {
    workflow: ".github/workflows/linux_arm_appimage.yml",
    step: "Sign with the current and the next updater key and collect canonical names",
    bundle: "unsigned/app_aarch64.AppImage",
  },
];

const FAKE_SIGNER = `
const fs = require("fs");
const args = process.argv.slice(2);
const at = args.indexOf("--app-version");
const version = at < 0 ? "" : args[at + 1];
const file = args[args.length - 1];
const trailer = version && !process.env.DROP_VERSION ? "\\tversion:" + version : "";
const text = "untrusted comment: test\\nAAAA\\ntrusted comment: timestamp:1\\tfile:x" + trailer + "\\nBBBB\\n";
fs.writeFileSync(file + ".sig", Buffer.from(text).toString("base64"));
`;

function read(name: string): string {
  return readFileSync(new URL(`../${name}`, import.meta.url), "utf8").replace(/\r\n/g, "\n");
}

function run_block(workflow: string, step: string): string {
  const lines = read(workflow).split("\n");
  const named = lines.findIndex((line) => line.trim() === `- name: ${step}`);

  if (named < 0) throw new Error(`${workflow} has no step named ${step}`);
  const start = lines.findIndex((line, i) => i > named && line.trim() === "run: |");
  const body: string[] = [];

  for (const line of lines.slice(start + 1)) {
    if (line.trim() !== "" && !line.startsWith("          ")) break;
    body.push(line.slice(10));
  }

  return body.join("\n");
}

const NEEDS_BASH = { skip: process.platform === "win32" ? "the signing steps run on Linux" : false };

function sign(target: SignTarget, env: Record<string, string>) {
  const dir = mkdtempSync(join(tmpdir(), "aster_release_signing_"));

  try {
    const cli = join(dir, "temp", "signer", "node_modules", "@tauri-apps", "cli");

    mkdirSync(cli, { recursive: true });
    writeFileSync(join(cli, "tauri.js"), FAKE_SIGNER);
    mkdirSync(dirname(join(dir, target.bundle)), { recursive: true });
    writeFileSync(join(dir, target.bundle), "bundle");
    const result = spawnSync("bash", ["-c", run_block(target.workflow, target.step)], {
      cwd: dir,
      encoding: "utf8",
      env: {
        ...process.env,
        RUNNER_TEMP: join(dir, "temp"),
        GITHUB_OUTPUT: join(dir, "output"),
        UPDATER_KEY_V1: "one",
        UPDATER_KEY_V1_PASSWORD: "",
        UPDATER_KEY_V2: "two",
        UPDATER_KEY_V2_PASSWORD: "",
        RELEASE_VERSION: "9.9.9",
        ...env,
      },
    });

    return { status: result.status, output: `${result.stdout}${result.stderr}` };
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

for (const target of SIGN_TARGETS) {
  test(`${target.workflow} signs updater bundles with the release version`, NEEDS_BASH, () => {
    const run = sign(target, {});
    assert.equal(run.status, 0, run.output);
  });

  test(`${target.workflow} stops when the release version is not set`, NEEDS_BASH, () => {
    const run = sign(target, { RELEASE_VERSION: "" });
    assert.notEqual(run.status, 0, run.output);
    assert.match(run.output, /::error::the release version is not set/);
  });

  test(`${target.workflow} stops when a signature lacks the release version`, NEEDS_BASH, () => {
    const run = sign(target, { DROP_VERSION: "1" });
    assert.notEqual(run.status, 0, run.output);
    assert.match(run.output, /::error::the signature of .* does not name version 9\.9\.9/);
  });

  test(`${target.workflow} takes the release version from the checked version step`, () => {
    const text = read(target.workflow);
    assert.match(text, /RELEASE_VERSION: \$\{\{ needs\.\w+\.outputs\.version \}\}/);
    assert.match(text, /version: \$\{\{ steps\.version\.outputs\.version \}\}/);
  });
}

test("the update manifest always names the release being built", () => {
  assert.match(read(".github/workflows/release.yml"), /const manifest = \{\n\s+version: v,\n/);
});

test("every Windows build installs the pinned NASM archive", () => {
  for (const name of [".github/workflows/release.yml", ".github/workflows/ci.yml"]) {
    const text = read(name);
    assert.doesNotMatch(text, /choco install nasm/);
    assert.equal(text.match(/run: bash scripts\/install_nasm\.sh/g)?.length, 2, name);
  }
});

function install_nasm(...overrides: string[]) {
  const dir = mkdtempSync(join(tmpdir(), "aster_nasm_"));
  try {
    mkdirSync(join(dir, "System32"));
    writeFileSync(join(dir, "System32", "tar.exe"), "#!/bin/sh\necho unpacked\n", { mode: 0o755 });
    const script = [
      "cygpath() { echo \"$2\"; }",
      "curl() { while [ \"$1\" != -o ]; do shift; done; echo other > \"$2\"; }",
      ...overrides,
      read("scripts/install_nasm.sh"),
    ].join("\n");
    return spawnSync("bash", ["-c", script], {
      encoding: "utf8",
      env: { ...process.env, RUNNER_TEMP: dir, SYSTEMROOT: dir, GITHUB_PATH: join(dir, "path") },
    });
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

test("the NASM installer rejects an archive with another hash", NEEDS_BASH, () => {
  const run = install_nasm();
  assert.notEqual(run.status, 0);
  assert.match(run.stdout, /::error::NASM .* does not match the pinned hash/);
  assert.doesNotMatch(run.stdout, /unpacked/);
});

test("the NASM installer unpacks with the tar that ships with Windows", NEEDS_BASH, () => {
  const run = install_nasm("sha256sum() { return 0; }");
  assert.match(run.stdout, /unpacked/);
  assert.doesNotMatch(run.stdout, /::error::/);
});
