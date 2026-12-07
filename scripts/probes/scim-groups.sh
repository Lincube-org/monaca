#!/usr/bin/env bash
#
# R3-01: SCIM Groups round trip, with a key bound to an organisation.
#
#   bash scripts/probes/scim-groups.sh
#
# The Users half lives in `scim.sh`; this is the half that needs a key naming an organisation,
# because a group belongs to one (ADR-0007 option 1). The refusal of a tenant-wide key is asserted
# there; here the same endpoint is exercised positively: create with a member, read it back, remove
# the member, delete the group.
set -uo pipefail

B="${MONACA_CONSOLE_URL:-https://logto.lincube.top}"
cd /opt/monaca || exit 1
set -a
. ./.env
set +a

pass=0
fail=0
ok() { pass=$((pass + 1)); echo "PASS $1"; }
no() { fail=$((fail + 1)); echo "FAIL $1"; }

cleanup() {
  [ -n "${GROUP_ID:-}" ] && curl -s -o /dev/null -X DELETE "$B/t/demo/scim/v2/Groups/$GROUP_ID" -H "authorization: Bearer ${GROUP_KEY:-}" 2>/dev/null || true
  [ -n "${MEMBER_ID:-}" ] && curl -s -o /dev/null -X DELETE "$B/t/demo/scim/v2/Users/$MEMBER_ID" -H "authorization: Bearer ${GROUP_KEY:-}" 2>/dev/null || true
  [ -n "${GROUP_KEY_ID:-}" ] && curl -s -o /dev/null -X DELETE "$B/v1/api-keys/$GROUP_KEY_ID" -H "authorization: Bearer $AT" 2>/dev/null || true
}
trap cleanup EXIT

BASIC=$(printf "monaca-admin:%s" "$MONACA_BOOTSTRAP_ADMIN_CLIENT_SECRET" | base64 -w0)
AT=$(curl -s -X POST "$B/t/demo/oauth2/token" -H "authorization: Basic $BASIC" \
  -H "content-type: application/x-www-form-urlencoded" \
  --data-urlencode "grant_type=client_credentials" --data-urlencode "scope=monaca:admin" \
  --data-urlencode "resource=$MONACA_PUBLIC_BASE_URL/v1" | grep -o "eyJ[A-Za-z0-9._-]*" | head -1)
[ -n "$AT" ] && ok "the tenant issued an admin token" || { echo "FAIL no token"; exit 1; }

ORG=$(curl -s -H "authorization: Bearer $AT" "$B/v1/orgs" | python3 -c 'import json,sys;print(next(r["id"] for r in json.load(sys.stdin)["items"] if r["slug"]=="acme"))' 2>/dev/null)
[ -n "$ORG" ] && ok "the organisation id is known" || no "could not resolve the org"

curl -s -X POST "$B/v1/api-keys" -H "authorization: Bearer $AT" -H "content-type: application/json" \
  -d "{\"name\":\"scim-groups-probe\",\"scopes\":[\"monaca:admin\"],\"access\":\"full\",\"org\":\"$ORG\"}" > /tmp/sg_key.json
GROUP_KEY=$(python3 -c 'import json;print(json.load(open("/tmp/sg_key.json")).get("key",""))' 2>/dev/null)
GROUP_KEY_ID=$(python3 -c 'import json;print(json.load(open("/tmp/sg_key.json")).get("id",""))' 2>/dev/null)
[ -n "$GROUP_KEY" ] && ok "a key bound to the organisation is issued" || no "org-bound key failed"

MEMBER=$(curl -s -X POST "$B/t/demo/scim/v2/Users" -H "authorization: Bearer $GROUP_KEY" \
  -H "content-type: application/scim+json" \
  --data-binary "{\"schemas\":[\"urn:ietf:params:scim:schemas:core:2.0:User\"],\"userName\":\"group-member-$RANDOM@probe.test\",\"emails\":[{\"value\":\"group-member-$RANDOM@probe.test\",\"primary\":true}],\"active\":true}" \
  | python3 -c 'import json,sys;print(json.load(sys.stdin).get("id",""))' 2>/dev/null)
MEMBER_ID="$MEMBER"
[ -n "$MEMBER" ] && ok "a member account exists to put in the group" || no "member create failed"

# A group member has to belong to the organisation first — a SCIM-created account is tenant-wide.
ADD=$(curl -s -o /tmp/sg_add.json -w "%{http_code}" -X POST "$B/v1/orgs/acme/members" \
  -H "authorization: Bearer $AT" -H "content-type: application/json" \
  -d "{\"account_id\":\"$MEMBER\",\"role\":\"member\"}")

curl -s -o /tmp/sg_group.json -X POST "$B/t/demo/scim/v2/Groups" -H "authorization: Bearer $GROUP_KEY" \
  -H "content-type: application/scim+json" \
  --data-binary "{\"schemas\":[\"urn:ietf:params:scim:schemas:core:2.0:Group\"],\"displayName\":\"probe-group\",\"members\":[{\"value\":\"$MEMBER\"}]}"
GROUP_ID=$(python3 -c 'import json;print(json.load(open("/tmp/sg_group.json")).get("id",""))' 2>/dev/null)
[ -n "$GROUP_ID" ] && ok "a group is created with a member" || no "group create failed: $(head -c 120 /tmp/sg_group.json)"

C=$(curl -s -o /tmp/sg_get.json -w "%{http_code}" "$B/t/demo/scim/v2/Groups/$GROUP_ID" -H "authorization: Bearer $GROUP_KEY")
COUNT=$(python3 -c 'import json;print(len(json.load(open("/tmp/sg_get.json")).get("members",[])))' 2>/dev/null)
[ "$C" = "200" ] && [ "$COUNT" = "1" ] && ok "GET /Groups/{id} returns the member" || no "group read -> $C members=$COUNT body=$(head -c 80 /tmp/sg_get.json)"

curl -s -o /tmp/sg_patch.json -X PATCH "$B/t/demo/scim/v2/Groups/$GROUP_ID" -H "authorization: Bearer $GROUP_KEY" \
  -H "content-type: application/scim+json" \
  --data-binary "{\"schemas\":[\"urn:ietf:params:scim:api:messages:2.0:PatchOp\"],\"Operations\":[{\"op\":\"remove\",\"path\":\"members\",\"value\":[{\"value\":\"$MEMBER\"}]}]}"
COUNT=$(curl -s "$B/t/demo/scim/v2/Groups/$GROUP_ID" -H "authorization: Bearer $GROUP_KEY" | \
  python3 -c 'import json,sys;print(len(json.load(sys.stdin).get("members",[])))' 2>/dev/null)
[ "$COUNT" = "0" ] && ok "PATCH removes the member" || no "members after patch = $COUNT"

C=$(curl -s -o /dev/null -w "%{http_code}" -X DELETE "$B/t/demo/scim/v2/Groups/$GROUP_ID" -H "authorization: Bearer $GROUP_KEY")
[ "$C" = "204" ] && ok "the group can be deleted (204)" || no "group delete -> $C"
GROUP_ID=""

echo "PASS=$pass FAIL=$fail"
[ "$fail" -eq 0 ]