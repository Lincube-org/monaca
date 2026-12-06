#!/usr/bin/env bash
#
# A custom hostname: the challenge is issued, the DNS lookup really happens, and the state machine
# refuses to skip it.
#
#   bash scripts/probes/custom-domain.sh
#
# A custom domain is the one place a tenant can point their own name at this server, so the states are
# the whole security story: a hostname that can be activated without proving control is a hostname an
# attacker can take. Every refusal here is the feature.
set -uo pipefail

B="${MONACA_CONSOLE_URL:-https://logto.lincube.top}"
HOST_NAME="login-$RANDOM.probe-domain.test"

pass=0
fail=0
ok() { pass=$((pass + 1)); echo "PASS $1"; }
no() { fail=$((fail + 1)); echo "FAIL $1"; }

cleanup() {
  [ -n "${HOST_NAME:-}" ] && curl -s -o /dev/null -X POST "$B/v1/tenant-domains/$HOST_NAME/revoke" \
    -H "authorization: Bearer $AT" 2>/dev/null || true
  rm -f /tmp/cd_*.json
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

# 1. The challenge.
C=$(curl -s -o /tmp/cd_create.json -w '%{http_code}' -X POST "$B/v1/tenant-domains" \
  -H "authorization: Bearer $AT" -H 'content-type: application/json' -d "{\"domain\":\"$HOST_NAME\"}")
RECORD=$(python3 -c 'import json;print(json.load(open("/tmp/cd_create.json")).get("verification_record",""))' 2>/dev/null)
VALUE=$(python3 -c 'import json;print(json.load(open("/tmp/cd_create.json")).get("verification_value",""))' 2>/dev/null)
STATE=$(python3 -c 'import json;print(json.load(open("/tmp/cd_create.json")).get("state",""))' 2>/dev/null)
[ "$C" = "201" ] && [ "$STATE" = "pending" ] && ok "a new hostname starts pending" || no "create -> $C $STATE"
[ "$RECORD" = "_monaca-verify.$HOST_NAME" ] && [ -n "$VALUE" ] &&
  ok "the DNS challenge names a record under the hostname" || no "challenge: $RECORD / $VALUE"

# 2. Nothing can be activated before that record exists.
C=$(curl -s -o /tmp/cd_act.json -w '%{http_code}' -X POST "$B/v1/tenant-domains/$HOST_NAME/activate" \
  -H "authorization: Bearer $AT")
[ "$C" = "409" ] && ok "activation before verification is refused (409)" || no "activate -> $C"

# 3. Verification actually asks DNS — this name has no records, so it cannot pass.
C=$(curl -s -o /tmp/cd_ver.json -w '%{http_code}' -X POST "$B/v1/tenant-domains/$HOST_NAME/verify" \
  -H "authorization: Bearer $AT")
grep -q 'could not resolve' /tmp/cd_ver.json &&
  [ "$C" = "503" ] && ok "verification performs the lookup and reports it could not resolve" ||
  no "verify -> $C: $(head -c 90 /tmp/cd_ver.json)"

# 4. Shapes that cannot be a hostname are refused.
BAD=""
for value in "http://$HOST_NAME" "$HOST_NAME/path" ""; do
  code=$(curl -s -o /dev/null -w '%{http_code}' -X POST "$B/v1/tenant-domains" \
    -H "authorization: Bearer $AT" -H 'content-type: application/json' \
    -d "{\"domain\":\"$value\"}")
  [ "$code" = "400" ] || BAD="$BAD [$value]=$code"
done
[ -z "$BAD" ] && ok "a scheme, a path or an empty name is refused (400)" || no "bad shapes:$BAD"

# 5. The same hostname cannot belong to two tenants.
C=$(curl -s -o /tmp/cd_dup.json -w '%{http_code}' -X POST "$B/v1/tenant-domains" \
  -H "authorization: Bearer $AT" -H 'content-type: application/json' -d "{\"domain\":\"$HOST_NAME\"}")
grep -q 'MONACA_DOMAIN' /tmp/cd_dup.json && [ "$C" = "409" ] &&
  ok "a hostname already taken is refused (409)" || no "duplicate -> $C"

# 6. Case is normalised: DNS is case-insensitive and the stored name has to be too.
UPPER="UPPER-$RANDOM.probe-domain.test"
C=$(curl -s -o /tmp/cd_upper.json -w '%{http_code}' -X POST "$B/v1/tenant-domains" \
  -H "authorization: Bearer $AT" -H 'content-type: application/json' -d "{\"domain\":\"$UPPER\"}")
STORED=$(python3 -c 'import json;print(json.load(open("/tmp/cd_upper.json")).get("host",""))' 2>/dev/null)
[ "$C" = "201" ] && [ "$STORED" = "$(echo "$UPPER" | tr 'A-Z' 'a-z')" ] &&
  ok "an uppercase name is stored lowercased" || no "case: $C -> $STORED"
curl -s -o /dev/null -X POST "$B/v1/tenant-domains/$STORED/revoke" -H "authorization: Bearer $AT" 2>/dev/null || true

# 7. Revoking leaves it unusable.
C=$(curl -s -o /tmp/cd_rev.json -w '%{http_code}' -X POST "$B/v1/tenant-domains/$HOST_NAME/revoke" \
  -H "authorization: Bearer $AT")
REVOKED=$(python3 -c 'import json;print(json.load(open("/tmp/cd_rev.json")).get("state",""))' 2>/dev/null)
[ "$C" = "200" ] && [ "$REVOKED" = "revoked" ] && ok "revoking moves it out of use" || no "revoke -> $C $REVOKED"
HOST_NAME=""

echo "PASS=$pass FAIL=$fail"
[ "$fail" -eq 0 ]
