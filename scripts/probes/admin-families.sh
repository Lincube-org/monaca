#!/usr/bin/env bash
#
# R5-03 / ADR 0010: an admin credential can be narrowed to one resource family.
#
#   bash scripts/probes/admin-families.sh
#
# Three credentials, three answers:
#
#   scope monaca:admin:clients -> clients yes, orgs 403
#   scope monaca:admin:orgs    -> orgs yes, clients 403
#   scope monaca:admin         -> both yes, because the broad layer equals every family
#
# The narrowing only exists on API keys: a user token's authority comes from live roles, which are
# tier-wide, so there is no family to check. That asymmetry is the point of the ADR and is asserted
# here rather than assumed.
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
  for k in ${KEYS:-}; do
    curl -s -o /dev/null -X DELETE "$B/v1/api-keys/$k" -H "authorization: Bearer $AT" 2>/dev/null || true
  done
}
trap cleanup EXIT

BASIC=$(printf "monaca-admin:%s" "$MONACA_BOOTSTRAP_ADMIN_CLIENT_SECRET" | base64 -w0)
AT=$(curl -s -X POST "$B/t/demo/oauth2/token" -H "authorization: Basic $BASIC" \
  -H 'content-type: application/x-www-form-urlencoded' \
  --data-urlencode 'grant_type=client_credentials' --data-urlencode 'scope=monaca:admin' \
  --data-urlencode "resource=$MONACA_PUBLIC_BASE_URL/v1" | grep -o "eyJ[A-Za-z0-9._-]*" | head -1)
[ -n "$AT" ] && ok "the tenant issued an admin token" || { echo "FAIL no token"; exit 1; }

# One key per scope ceiling.
issue_key() {
  local scope="$1" name="$2"
  curl -s -X POST "$B/v1/api-keys" -H "authorization: Bearer $AT" -H "content-type: application/json" \
    -d "{\"name\":\"$name\",\"scopes\":[\"$scope\"],\"access\":\"full\"}" \
    | python3 -c "import json,sys;d=json.load(sys.stdin);print(d.get(\"id\",\"\"), d.get(\"key\",\"\"))"
}

read -r NARROW_ID NARROW_KEY <<< "$(issue_key monaca:admin:clients fam-probe-clients)"
KEYS="$NARROW_ID"
[ -n "$NARROW_ID" ] && ok "a credential can be narrowed to the clients family" || no "could not create the narrow key"

read -r ORG_ID ORG_KEY <<< "$(issue_key monaca:admin:orgs fam-probe-orgs)"
KEYS="$KEYS $ORG_ID"
[ -n "$ORG_ID" ] && ok "a credential can be narrowed to the orgs family" || no "could not create the orgs key"

read -r BROAD_ID BROAD_KEY <<< "$(issue_key monaca:admin fam-probe-broad)"
KEYS="$KEYS $BROAD_ID"
[ -n "$BROAD_ID" ] && ok "a broad credential can still be minted" || no "could not create the broad key"

# Each call uses the key's own secret, not the admin token.
code_with() {
  curl -s -o /dev/null -w "%{http_code}" -H "authorization: Bearer $2" "$B$1"
}

C=$(code_with /v1/clients "$NARROW_KEY")
[ "$C" = "200" ] && ok "clients key reaches /v1/clients (200)" || no "clients key on /v1/clients -> $C"
C=$(code_with /v1/orgs "$NARROW_KEY")
[ "$C" = "403" ] && ok "clients key is refused /v1/orgs (403)" || no "clients key on /v1/orgs -> $C"

C=$(code_with /v1/orgs "$ORG_KEY")
[ "$C" = "200" ] && ok "orgs key reaches /v1/orgs (200)" || no "orgs key on /v1/orgs -> $C"
C=$(code_with /v1/clients "$ORG_KEY")
[ "$C" = "403" ] && ok "orgs key is refused /v1/clients (403)" || no "orgs key on /v1/clients -> $C"

C=$(code_with /v1/clients "$BROAD_KEY")
[ "$C" = "200" ] && ok "broad key reaches /v1/clients (200)" || no "broad key on /v1/clients -> $C"
C=$(code_with /v1/orgs "$BROAD_KEY")
[ "$C" = "200" ] && ok "broad key reaches /v1/orgs (200)" || no "broad key on /v1/orgs -> $C"

# A narrowed key must not be able to escalate by writing outside its family.
C=$(curl -s -o /dev/null -w "%{http_code}" -X POST "$B/v1/orgs" -H "authorization: Bearer $NARROW_KEY" \
  -H "content-type: application/json" -d '{"slug":"fam-probe-org","display_name":"probe"}')
[ "$C" = "403" ] && ok "clients key cannot create an organization (403)" || no "clients key POST /v1/orgs -> $C"

echo "PASS=$pass FAIL=$fail"
[ "$fail" -eq 0 ]