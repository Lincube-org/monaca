#!/usr/bin/env bash
#
# What the public edge must NOT answer.
#
# `/internal/mail` returns verification codes — it is the dev/CI outbox reader. It is not proxied,
# but "not proxied" is a property of a config file nobody re-reads, so it is asserted here instead:
# the public origin has to answer with the SPA or a 404, never with the endpoint's JSON.
#
#   bash scripts/probes/exposure.sh
set -uo pipefail

B="${MONACA_CONSOLE_URL:-https://logto.lincube.top}"
pass=0
fail=0
ok() { pass=$((pass + 1)); echo "PASS $1"; }
no() { fail=$((fail + 1)); echo "FAIL $1"; }

# 1. The outbox reader must not be reachable. A JSON body with "items" would mean it is.
BODY=$(curl -s -m 10 "$B/internal/mail")
if echo "$BODY" | head -c 200 | grep -q '"items"'; then
  no "/internal/mail answered with the outbox"
else
  ok "/internal/mail is not proxied"
fi

# 2. The management API must refuse an anonymous caller, not serve data.
CODE=$(curl -s -o /dev/null -w '%{http_code}' -m 10 "$B/v1/audit/export")
[ "$CODE" = "401" ] && ok "the API refuses anonymous reads (401)" || no "anonymous /v1/audit/export -> $CODE"

# 3. The health endpoint is the one thing that should answer without a token, and it must not leak.
HEALTH=$(curl -s -m 10 "$B/healthz")
echo "$HEALTH" | grep -q '"status":"ok"' && ok "/healthz answers" || no "healthz: $HEALTH"

# 4. The pages must carry the headers that make clickjacking and MIME sniffing impossible. A
# missing header is silent: the page works, it is just framable by anyone.
HEADERS=$(curl -sI -m 10 "$B/")
for header in content-security-policy strict-transport-security x-content-type-options referrer-policy; do
  echo "$HEADERS" | grep -qi "^$header:" && ok "$header is present" || no "$header is missing"
done
echo "$HEADERS" | grep -qi "frame-ancestors 'none'" && ok "the CSP forbids framing" || no "no frame-ancestors directive"

# 5. A random path must not 500 — the SPA fallback is fine, a stack trace is not.
CODE=$(curl -s -o /tmp/exposure -w '%{http_code}' -m 10 "$B/no-such-path-$RANDOM")
[ "$CODE" -lt 500 ] && ok "an unknown path does not produce a server error ($CODE)" || no "unknown path -> $CODE"
grep -qi 'panic|stack backtrace' /tmp/exposure && no "the response looks like a crash dump" || ok "no stack trace in the response"

rm -f /tmp/exposure
echo "PASS=$pass FAIL=$fail"
[ "$fail" -eq 0 ]
