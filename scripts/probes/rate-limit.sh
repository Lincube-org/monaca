#!/usr/bin/env bash
#
# Rate limiting: the gate closes at the configured count, says when to come back, and is scoped to the
# endpoint it names.
#
#   bash scripts/probes/rate-limit.sh
#
# The cleanup matters more than the test: this probe deliberately throttles the token endpoint, so a
# failed run that did not restore the defaults would leave the tenant unable to mint tokens. The trap
# restores the exact rows read at the start, and the last check proves the endpoint works again.
set -uo pipefail

B="${MONACA_CONSOLE_URL:-https://logto.lincube.top}"

pass=0
fail=0
ok() { pass=$((pass + 1)); echo "PASS $1"; }
no() { fail=$((fail + 1)); echo "FAIL $1"; }

ORIGINAL=""
restore() {
  [ -n "$ORIGINAL" ] && curl -s -o /dev/null -X PATCH "$B/v1/rate-limits" \
    -H "authorization: Bearer $AT" -H 'content-type: application/json' \
    -d "{\"items\":$ORIGINAL}" 2>/dev/null || true
  rm -f /tmp/rl_*.json
}
trap restore EXIT

cd /opt/monaca
set -a
. ./.env
set +a
BASIC=$(printf 'monaca-admin:%s' "$MONACA_BOOTSTRAP_ADMIN_CLIENT_SECRET" | base64 -w0)
AT=$(curl -s -X POST "$B/t/demo/oauth2/token" -H "authorization: Basic $BASIC" \
  -H 'content-type: application/x-www-form-urlencoded' \
  --data-urlencode 'grant_type=client_credentials' --data-urlencode 'scope=monaca:admin' \
  --data-urlencode "resource=$MONACA_PUBLIC_BASE_URL/v1" | grep -o 'eyJ[A-Za-z0-9._-]*' | head -1)

# Remember what was there, so the trap can put it back.
ORIGINAL=$(curl -s -H "authorization: Bearer $AT" "$B/v1/rate-limits" |
  python3 -c "import json,sys; print(json.dumps([{'endpoint': i['endpoint'], 'limit': i['limit'], 'window_secs': i['window_secs']} for i in json.load(sys.stdin)['items']]))" 2>/dev/null)
[ -n "$ORIGINAL" ] && ok "the current overrides were read" || no "could not read the overrides"

# 1. A deliberately small limit on the token endpoint.
C=$(curl -s -o /dev/null -w '%{http_code}' -X PATCH "$B/v1/rate-limits" \
  -H "authorization: Bearer $AT" -H 'content-type: application/json' \
  -d '{"items":[{"endpoint":"token","limit":2,"window_secs":60}]}')
[ "$C" = "200" ] && ok "a two-per-minute limit is set on the token endpoint" || no "patch -> $C"

# 2. Keep asking until it refuses.
CODES=""
for _ in $(seq 1 8); do
  CODE=$(curl -s -o /tmp/rl_last.json -w '%{http_code}' -X POST "$B/t/demo/oauth2/token" \
    -H "authorization: Basic $BASIC" -H 'content-type: application/x-www-form-urlencoded' \
    --data-urlencode 'grant_type=client_credentials' --data-urlencode "resource=$MONACA_PUBLIC_BASE_URL/v1" -D /tmp/rl_hdr.txt)
  CODES="$CODES $CODE"
  [ "$CODE" = "429" ] && break
done
echo "  statuses:$CODES"
echo "$CODES" | grep -q 429 && ok "the gate closes" || no "never refused:$CODES"

# 3. The refusal is actionable: a 429 with Retry-After and a documented code.
RETRY=$(tr -d '\r' < /tmp/rl_hdr.txt | sed -n 's/^[Rr]etry-[Aa]fter: //p')
[ -n "$RETRY" ] && [ "$RETRY" -gt 0 ] 2>/dev/null && ok "the refusal carries Retry-After ($RETRY s)" || no "no usable Retry-After: $RETRY"
grep -q 'MONACA_TOO_MANY_ATTEMPTS' /tmp/rl_last.json &&
  ok "the body names the condition (MONACA_TOO_MANY_ATTEMPTS)" || no "the body did not name the condition"

# 4. It is scoped: another endpoint class is not throttled by this.
C=$(curl -s -o /dev/null -w '%{http_code}' -H "authorization: Bearer $AT" "$B/v1/rate-limits")
[ "$C" = "200" ] && ok "the management endpoint is unaffected" || no "management -> $C"

# 5. Restoring the defaults lifts it immediately.
ORIGINAL_COPY=$ORIGINAL
restore
ORIGINAL=""
sleep 1
C=$(curl -s -o /dev/null -w '%{http_code}' -X POST "$B/t/demo/oauth2/token" -H "authorization: Basic $BASIC" \
  -H 'content-type: application/x-www-form-urlencoded' --data-urlencode 'grant_type=client_credentials' \
  --data-urlencode "resource=$MONACA_PUBLIC_BASE_URL/v1")
[ "$C" = "200" ] && ok "restoring the defaults lets the endpoint work again" || no "after restore -> $C"

echo "PASS=$pass FAIL=$fail"
[ "$fail" -eq 0 ]
