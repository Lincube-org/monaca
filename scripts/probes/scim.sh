#!/usr/bin/env bash
#
# SCIM 2.0: discovery, a user's whole life, and the two refusals that keep it safe.
#
#   bash scripts/probes/scim.sh
#
# What makes SCIM worth testing rather than assuming: the provisioning clients that use it (Okta,
# Entra) call **GET /Users/{id}** right after a create or a patch to confirm what was stored. When
# that answered 405 they retried the create, and one user became several. RFC 7644 §3.4.1 defines the
# endpoint; it is now implemented, and this probe is what holds it.
set -uo pipefail

B="${MONACA_CONSOLE_URL:-https://logto.lincube.top}"
EMAIL="scim-probe-$RANDOM@demo.localhost"

pass=0
fail=0
ok() { pass=$((pass + 1)); echo "PASS $1"; }
no() { fail=$((fail + 1)); echo "FAIL $1"; }

cleanup() {
  [ -n "${SCIM_ID:-}" ] && curl -s -o /dev/null -X DELETE "$B/v1/accounts/$SCIM_ID?confirm=$EMAIL" -H "authorization: Bearer $AT" 2>/dev/null || true
  [ -n "${KEY_ID:-}" ] && curl -s -o /dev/null -X DELETE "$B/v1/api-keys/$KEY_ID" -H "authorization: Bearer $AT" 2>/dev/null || true
  rm -f /tmp/scim_*.json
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

# A SCIM key is an API key with full access — there is no separate credential type.
C=$(curl -s -o /tmp/scim_key.json -w '%{http_code}' -X POST "$B/v1/api-keys" \
  -H "authorization: Bearer $AT" -H 'content-type: application/json' \
  -d '{"name":"scim-probe","scopes":["monaca:admin"],"access":"full"}')
[ "$C" = "201" ] && ok "a full-access key is issued for provisioning" || no "key -> $C"
KEY=$(python3 -c 'import json;print(json.load(open("/tmp/scim_key.json"))["key"])' 2>/dev/null)
KEY_ID=$(python3 -c 'import json;print(json.load(open("/tmp/scim_key.json"))["id"])' 2>/dev/null)

# 0. A key that reaches another family does not reach this one.
#
#    Provisioning credentials are the narrowest a deployment issues: long-lived, kept in another
#    vendor's configuration, and only ever needing to write users and groups. Before the scim family
#    existed, SCIM demanded the full tier and then ignored what the key's own scopes said.
C=$(curl -s -o /tmp/scim_narrow.json -w '%{http_code}' -X POST "$B/v1/api-keys" \
  -H "authorization: Bearer $AT" -H 'content-type: application/json' \
  -d '{"name":"scim-narrow-probe","scopes":["monaca:admin:clients"],"access":"full"}')
NARROW=$(python3 -c 'import json;print(json.load(open("/tmp/scim_narrow.json"))["key"])' 2>/dev/null)
NARROW_ID=$(python3 -c 'import json;print(json.load(open("/tmp/scim_narrow.json"))["id"])' 2>/dev/null)
C=$(curl -s -o /tmp/scim_narrow_read.json -w '%{http_code}' -H "authorization: Bearer $NARROW" "$B/t/demo/scim/v2/Users")
[ "$C" = "403" ] && ok "a key that only reaches clients cannot read SCIM users (403)" || no "narrow key -> $C"
curl -s -o /dev/null -X DELETE "$B/v1/api-keys/$NARROW_ID" -H "authorization: Bearer $AT" 2>/dev/null || true

# 1. Discovery.
ALL=""
for path in ServiceProviderConfig ResourceTypes Schemas; do
  code=$(curl -s -o /tmp/scim_disc.json -w '%{http_code}' -H "authorization: Bearer $KEY" "$B/t/demo/scim/v2/$path")
  [ "$code" = "200" ] || ALL="$ALL $path=$code"
done
[ -z "$ALL" ] && ok "the three discovery endpoints answer" || no "discovery:$ALL"

# 2. Create.
python3 - "$EMAIL" <<'PY' > /tmp/scim_user.json
import json, sys
json.dump({"schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
           "userName": sys.argv[1],
           "name": {"givenName": "Scim", "familyName": "Probe"},
           "emails": [{"value": sys.argv[1], "primary": True}],
           "active": True}, sys.stdout)
PY
C=$(curl -s -o /tmp/scim_created.json -w '%{http_code}' -X POST "$B/t/demo/scim/v2/Users" \
  -H "authorization: Bearer $KEY" -H 'content-type: application/scim+json' --data-binary @/tmp/scim_user.json)
SCIM_ID=$(python3 -c 'import json;print(json.load(open("/tmp/scim_created.json"))["id"])' 2>/dev/null)
[ "$C" = "201" ] && [ -n "$SCIM_ID" ] && ok "a user is created through SCIM" || no "create -> $C"

# 3. Read it back by id — the call the provisioning clients make.
C=$(curl -s -o /tmp/scim_get.json -w '%{http_code}' -H "authorization: Bearer $KEY" "$B/t/demo/scim/v2/Users/$SCIM_ID")
READ=$(python3 -c 'import json;d=json.load(open("/tmp/scim_get.json"));print(d.get("userName"), d.get("active"))' 2>/dev/null)
[ "$C" = "200" ] && [ "$READ" = "$EMAIL True" ] && ok "GET /Users/{id} returns the stored resource" || no "get -> $C $READ"

# 4. Listing without a filter is refused, with the reason.
C=$(curl -s -o /tmp/scim_nofilter.json -w '%{http_code}' -H "authorization: Bearer $KEY" "$B/t/demo/scim/v2/Users")
grep -q 'only filter=userName' /tmp/scim_nofilter.json &&
  [ "$C" = "400" ] && ok "listing without a filter is refused with the reason" || no "unfiltered list -> $C"

# 5. A filter finds it.
C=$(curl -s -o /tmp/scim_list.json -w '%{http_code}' -H "authorization: Bearer $KEY" \
  "$B/t/demo/scim/v2/Users?filter=userName%20eq%20%22$(python3 -c "import urllib.parse,sys;print(urllib.parse.quote(sys.argv[1],safe=''))" "$EMAIL")%22")
TOTAL=$(python3 -c 'import json;print(json.load(open("/tmp/scim_list.json")).get("totalResults"))' 2>/dev/null)
[ "$C" = "200" ] && [ "$TOTAL" = "1" ] && ok "a userName filter returns exactly that user" || no "filter -> $C total=$TOTAL"

# 6. Deactivation through PATCH, and the deprovisioned state is what a read returns.
python3 - <<'PY' > /tmp/scim_patch.json
import json, sys
json.dump({"schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
           "Operations": [{"op": "replace", "path": "active", "value": False}]}, sys.stdout)
PY
C=$(curl -s -o /dev/null -w '%{http_code}' -X PATCH "$B/t/demo/scim/v2/Users/$SCIM_ID" \
  -H "authorization: Bearer $KEY" -H 'content-type: application/scim+json' --data-binary @/tmp/scim_patch.json)
STATE=$(curl -s -H "authorization: Bearer $KEY" "$B/t/demo/scim/v2/Users/$SCIM_ID" |
  python3 -c 'import json,sys;print(json.load(sys.stdin).get("active"))' 2>/dev/null)
[ "$C" = "200" ] && [ "$STATE" = "False" ] && ok "PATCH deactivates, and the next read says so" || no "patch -> $C active=$STATE"

# 7. Groups need a key bound to an organisation, and say so instead of guessing.
C=$(curl -s -o /tmp/scim_groups.json -w '%{http_code}' -H "authorization: Bearer $KEY" "$B/t/demo/scim/v2/Groups")
grep -q 'not bound to an organisation' /tmp/scim_groups.json &&
  [ "$C" = "400" ] && ok "a tenant-wide key is refused for groups, with the reason" || no "groups -> $C"

echo "PASS=$pass FAIL=$fail"
[ "$fail" -eq 0 ]
