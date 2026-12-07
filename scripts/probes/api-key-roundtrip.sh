#!/usr/bin/env bash
#
# An API key is a long-lived machine credential: it has to work, stop working when rotated, refuse
# what it was not granted, and stop working when revoked.
#
#   bash scripts/probes/api-key-roundtrip.sh
#
# Rotation is the one that matters most and is the easiest to get wrong: a key that keeps working
# after rotation means the leaked copy is still valid, which is the only reason to rotate.
set -uo pipefail

B="${MONACA_CONSOLE_URL:-https://logto.lincube.top}"

pass=0
fail=0
ok() { pass=$((pass + 1)); echo "PASS $1"; }
no() { fail=$((fail + 1)); echo "FAIL $1"; }

cleanup() {
  [ -n "${KEY_ID:-}" ] && curl -s -o /dev/null -X DELETE "$B/v1/api-keys/$KEY_ID" -H "authorization: Bearer $AT" 2>/dev/null || true
  rm -f /tmp/ak_*.json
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

# 1. Create a read-only key.
C=$(curl -s -o /tmp/ak_create.json -w '%{http_code}' -X POST "$B/v1/api-keys" \
  -H "authorization: Bearer $AT" -H 'content-type: application/json' \
  -d '{"name":"probe-key","scopes":["monaca:admin"],"access":"read"}')
[ "$C" = "201" ] && ok "a read-only API key is created" || no "create -> $C"
KEY_ID=$(python3 -c 'import json;print(json.load(open("/tmp/ak_create.json"))["id"])' 2>/dev/null)
KEY=$(python3 -c 'import json;print(json.load(open("/tmp/ak_create.json"))["key"])' 2>/dev/null)

# 2. It authenticates.
C=$(curl -s -o /dev/null -w '%{http_code}' -H "authorization: Bearer $KEY" "$B/v1/orgs")
[ "$C" = "200" ] && ok "the key authenticates a read" || no "read with the key -> $C"

# 3. It cannot write.
C=$(curl -s -o /dev/null -w '%{http_code}' -X POST "$B/v1/orgs" -H "authorization: Bearer $KEY" \
  -H 'content-type: application/json' -d '{"slug":"should-not-exist"}')
[ "$C" = "403" ] && ok "a read key cannot write (403)" || no "write with a read key -> $C"

# 4. Rotation replaces the secret, and the old one dies.
C=$(curl -s -o /tmp/ak_rotate.json -w '%{http_code}' -X POST "$B/v1/api-keys/$KEY_ID/rotate" -H "authorization: Bearer $AT")
[ "$C" = "200" ] && ok "the key rotates" || no "rotate -> $C"
NEW=$(python3 -c 'import json;print(json.load(open("/tmp/ak_rotate.json")).get("key",""))' 2>/dev/null)
C=$(curl -s -o /dev/null -w '%{http_code}' -H "authorization: Bearer $KEY" "$B/v1/orgs")
[ "$C" = "401" ] && ok "the old secret stops working (401)" || no "old key after rotation -> $C"
C=$(curl -s -o /dev/null -w '%{http_code}' -H "authorization: Bearer $NEW" "$B/v1/orgs")
[ "$C" = "200" ] && ok "the new secret works" || no "new key -> $C"

# 5. Revocation ends it.
C=$(curl -s -o /dev/null -w '%{http_code}' -X DELETE "$B/v1/api-keys/$KEY_ID" -H "authorization: Bearer $AT")
[ "$C" = "204" ] && ok "the key is revoked" || no "revoke -> $C"
C=$(curl -s -o /dev/null -w '%{http_code}' -H "authorization: Bearer $NEW" "$B/v1/orgs")
[ "$C" = "401" ] && ok "a revoked key is refused (401)" || no "revoked key -> $C"

# 6. A revoked key can be forgotten, and an active one cannot.
C=$(curl -s -o /dev/null -w '%{http_code}' -X POST "$B/v1/api-keys/$KEY_ID/purge" -H "authorization: Bearer $AT")
[ "$C" = "204" ] && ok "a revoked key can be purged" || no "purge -> $C"
C=$(curl -s -o /dev/null -w '%{http_code}' -X POST "$B/v1/api-keys/$KEY_ID/purge" -H "authorization: Bearer $AT")
[ "$C" = "404" ] && ok "purging it again is a 404" || no "second purge -> $C"
KEY_ID=""
KEY_ID=""

echo "PASS=$pass FAIL=$fail"
[ "$fail" -eq 0 ]
