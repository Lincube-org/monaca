#!/usr/bin/env bash
#
# Every browser probe, in one run.
#
#   CDP_PORT=9222 bash scripts/probes/browser-suite.sh
#
# Needs a Chrome started with --remote-debugging-port, and a deployment to point at. These probes
# cannot live in `verify-deploy.sh` because that runs over SSH on a host with no browser; this is the
# entry for the machine that has one.
#
# `consent-flow.mjs` additionally needs CLIENT_ID naming a third-party client that has never been
# approved for this account — consent is remembered, and a second run sees no consent block. When it
# is not set, that one probe is skipped rather than failing for the wrong reason.
set -uo pipefail

cd "$(dirname "$0")/../.." || exit 1
: "${CDP_PORT:?set CDP_PORT to the Chrome debugging port}"

export CDP_PORT
export CONSOLE_URL="${CONSOLE_URL:-https://logto.lincube.top}"
export AUTH_UI_URL="${AUTH_UI_URL:-https://auth.lincube.top}"

pass=0
fail=0
skipped=0
failed_suites=""

run() {
  local name="$1"; shift
  local out status
  out=$(node "$@" 2>&1)
  status=$?
  printf "%s\n" "$out" | sed "s/^/    /"
  local p f
  p=$(printf "%s\n" "$out" | grep -c "^PASS" || true)
  f=$(printf "%s\n" "$out" | grep -c "^FAIL" || true)
  pass=$((pass + p))
  fail=$((fail + f))
  if [ "$status" -ne 0 ] || [ "$f" -ne 0 ]; then
    failed_suites="$failed_suites $name"
  fi
}

echo "=== ui-tour ==="
run ui-tour scripts/ui-tour.mjs

echo "=== signout ==="
run signout scripts/probes/signout.mjs

echo "=== session idle ==="
run session-idle scripts/probes/session-idle.mjs

echo "=== passkey ==="
run passkey scripts/probes/passkey-flow.mjs

echo "=== consent ==="
if [ -n "${CLIENT_ID:-}" ]; then
  run consent scripts/probes/consent-flow.mjs
else
  echo "    SKIP consent-flow: set CLIENT_ID to a third-party client with no prior consent"
  skipped=$((skipped + 1))
fi

echo
echo "PASS=$pass FAIL=$fail SKIPPED=$skipped"
[ -z "$failed_suites" ] && [ "$fail" -eq 0 ] || { echo "failed:$failed_suites"; exit 1; }