#!/usr/bin/env bash
set -euo pipefail

SOURCE_BOOTSTRAP=scripts/aspire-v23-bootstrap-apply.sh
EXPECTED_SOURCE_SHA256=cc657c4a0ef0dd30d7b656c73867eb7ec79b4da28e84ab6c74588e6ffefe4d9b
EXPECTED_RUNTIME_PATCHER_SHA256=11ff9b4ac9012e72586fcc431985167a05ac68f1d2d449865fd36ba8e2a0cee2
EXPECTED_FINAL_RUN_SHA256=d9d6e8fc6408a5d905f0deec63f026c6b3851db958fc2a9c5a9c2d970b404fc9

test -f "$SOURCE_BOOTSTRAP"
test "$(shasum -a 256 "$SOURCE_BOOTSTRAP" | awk '{print $1}')" = "$EXPECTED_SOURCE_SHA256"
test "$(shasum -a 256 scripts/aspire-v22-runtime-hardening.py | awk '{print $1}')" = "$EXPECTED_RUNTIME_PATCHER_SHA256"

TMP_BOOTSTRAP="$(mktemp "${TMPDIR:-/tmp}/aspire-v24-bootstrap.XXXXXX.sh")"
cleanup_v24_wrapper() {
  rm -f "$TMP_BOOTSTRAP"
}
trap cleanup_v24_wrapper EXIT
cp "$SOURCE_BOOTSTRAP" "$TMP_BOOTSTRAP"

python3 - "$TMP_BOOTSTRAP" <<'PY_PATCH_V24_WRAPPER'
from pathlib import Path
import sys

path = Path(sys.argv[1])
source = path.read_text(encoding="utf-8")
replacements = [
    (
        "ab2bc7836d66b492a81e88103a078c873562022741060b29b1581a1588224921",
        "11ff9b4ac9012e72586fcc431985167a05ac68f1d2d449865fd36ba8e2a0cee2",
        1,
        "runtime-patcher-sha",
    ),
    (
        "15d852ebaab817a79954a0687d9dff18beb0efd6bd8c9a4dc44a2e426c40b2d7",
        "d9d6e8fc6408a5d905f0deec63f026c6b3851db958fc2a9c5a9c2d970b404fc9",
        1,
        "final-run-sha",
    ),
    (
        "evidence-aspire120006-macos-v23-instrumented",
        "evidence-aspire120006-macos-v24-instrumented",
        1,
        "default-evidence-directory",
    ),
    (
        "final-v22-runtime-run.sh",
        "final-v24-runtime-run.sh",
        1,
        "final-run-label",
    ),
    (
        "final-v22-runtime-browser.js",
        "final-v24-runtime-browser.js",
        1,
        "final-browser-label",
    ),
]
for old, new, expected_count, label in replacements:
    count = source.count(old)
    if count != expected_count:
        raise SystemExit(f"{label} marker count={count}, expected={expected_count}")
    source = source.replace(old, new, expected_count)
path.write_text(source, encoding="utf-8")
PY_PATCH_V24_WRAPPER

bash -n "$TMP_BOOTSTRAP"
grep -Fq "$EXPECTED_RUNTIME_PATCHER_SHA256" "$TMP_BOOTSTRAP"
grep -Fq "$EXPECTED_FINAL_RUN_SHA256" "$TMP_BOOTSTRAP"
if grep -Fq '15d852ebaab817a79954a0687d9dff18beb0efd6bd8c9a4dc44a2e426c40b2d7' "$TMP_BOOTSTRAP"; then
  echo "stale v22 final run hash remains" >&2
  exit 41
fi
if grep -Fq 'ab2bc7836d66b492a81e88103a078c873562022741060b29b1581a1588224921' "$TMP_BOOTSTRAP"; then
  echo "stale runtime patcher hash remains" >&2
  exit 42
fi

bash "$TMP_BOOTSTRAP"
