#!/usr/bin/env bash
set -euo pipefail

NASM_VERSION=3.02
NASM_SHA256=161d0bfaff53c2f9e9f3e69fd0672323ebabafd1268976a5cec11be92a19aee7

work="$(cygpath -u "$RUNNER_TEMP")"
archive="$work/nasm-$NASM_VERSION-win64.zip"
curl -fsSL --retry 3 -o "$archive" "https://www.nasm.us/pub/nasm/releasebuilds/$NASM_VERSION/win64/nasm-$NASM_VERSION-win64.zip"
if ! echo "$NASM_SHA256  $archive" | sha256sum --check --strict --quiet -; then
  echo "::error::NASM $NASM_VERSION does not match the pinned hash"
  exit 1
fi
"$(cygpath -u "$SYSTEMROOT")/System32/tar.exe" -xf "$(cygpath -w "$archive")" -C "$(cygpath -w "$work")"
"$work/nasm-$NASM_VERSION/nasm.exe" -v
cygpath -w "$work/nasm-$NASM_VERSION" >> "$GITHUB_PATH"
