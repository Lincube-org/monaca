#!/usr/bin/env bash
#
# Account merge: two accounts become one, the absorbed one stops existing, and the merge is audited.
#
#   bash scripts/probes/account-merge.sh
#
# This is a destructive operation, so the negative case matters as much as the positive one: an
# account must not be able to absorb itself, and the refusal must be a 400 with a reason rather than
# a silent no-op that leaves the operator believing the merge happened.
set -uo pipefail

B="${MONACA_CONSOLE_URL:-https://logto.lincube.top}"

pass=0
fail=0
ok() { pass=$((pass + 1)); echo "PASS $1"; }
no() { fail=$((fail + 1)); echo "FAIL $1"; }

cleanup() {
  if [ -n "${SURVIVOR:-}" ] && [ -n "${SURVIVOR_EMAIL:-}" ]; then
    curl -s -o /dev/null -X DELETE "$B/v1/accounts/$SURVIVOR?confirm=$SURVIVOR_EMAIL" -H "authorization: Bearer $AT" 2>/dev/null || true
  fi
  rm -f /tmp/am_*.json
}
trap cleanup EXIT

cd /opt/monaca
set -a
. ./.env
set +a
BASIC=$(printf 'monaca-admin:%s' "$MONACA_BOOTSTRAP_ADMIN_CLIENT_SECRET" | base64 -w0)
AT=$(curl -s -X POST "$B/t/demo/oauth2/token" -H "authorization: Basic $BASIC" \
  -H 'content-type: application/x-www-form-urlencoded' \
  --data-urlencode 'grant_type=client_credentials' --data-urlencode 'scope=monaca:admin' \
  --data-urlencode "resource=$MONACA_PUBLIC_BASE_URL/v1" | grep -o 'eyJ[A-Za-z0-9._-]*' | head -1)

SURVIVOR_EMAIL="merge-survivor-$RANDOM@demo.localhost"
ABSORBED_EMAIL="merge-absorbed-$RANDOM@demo.localhost"
mk() {
  curl -s -X POST "$B/v1/accounts" -H "authorization: Bearer $AT" -H 'content-type: application/json' \
    -d "{\"email\":\"$1\",\"display_name\":\"$2\",\"password\":\"Merge-pass-1\"}"
}
SURVIVOR=$(mk "$SURVIVOR_EMAIL" "Merge Survivor" | python3 -c 'import json,sys;print(json.load(sys.stdin)["id"])')
ABSORBED=$(mk "$ABSORBED_EMAIL" "Merge Absorbed" | python3 -c 'import json,sys;print(json.load(sys.stdin)["id"])')
[ -n "$SURVIVOR" ] && [ -n "$ABSORBED" ] && ok "two accounts exist to merge" || no "could not create the pair"

# 1. An account cannot absorb itself.
C=$(curl -s -o /tmp/am_self.json -w '%{http_code}' -X POST "$B/v1/accounts/$SURVIVOR/merge" \
  -H "authorization: Bearer $AT" -H 'content-type: application/json' -d "{\"absorbed\":\"$SURVIVOR\"}")
[ "$C" = "400" ] && ok "merging an account into itself is refused (400)" || no "self-merge -> $C"

# 2. The merge itself.
C=$(curl -s -o /tmp/am_merge.json -w '%{http_code}' -X POST "$B/v1/accounts/$SURVIVOR/merge" \
  -H "authorization: Bearer $AT" -H 'content-type: application/json' -d "{\"absorbed\":\"$ABSORBED\"}")
[ "$C" = "200" ] && ok "the merge succeeds" || no "merge -> $C"
python3 -c 'import json; d=json.load(open("/tmp/am_merge.json")); assert d.get("survivor") and d.get("absorbed") and d.get("merged_at")' 2>/dev/null &&
  ok "the answer names the survivor, the absorbed account and the time" || no "incomplete merge answer"

# 3. The absorbed account is gone; the survivor is not.
C=$(curl -s -o /dev/null -w '%{http_code}' -H "authorization: Bearer $AT" "$B/v1/accounts/$ABSORBED")
[ "$C" = "404" ] && ok "the absorbed account no longer exists" || no "absorbed still answers $C"
C=$(curl -s -o /dev/null -w '%{http_code}' -H "authorization: Bearer $AT" "$B/v1/accounts/$SURVIVOR")
[ "$C" = "200" ] && ok "the survivor still exists" || no "survivor -> $C"

# 4. It was audited.
curl -s -H "authorization: Bearer $AT" "$B/v1/audit?limit=40" |
  grep -q 'account.merged' && ok "the merge is in the tenant audit trail" || no "no account.merged event"

echo "PASS=$pass FAIL=$fail"
[ "$fail" -eq 0 ]
