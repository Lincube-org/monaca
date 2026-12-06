#!/usr/bin/env bash
#
# A new person, end to end: created, invited, signed in, refused for lack of a role, then allowed
# once a role is granted.
#
# This is the path the console never shows and no unit test covers: it crosses the admin API, the
# BFF, the sign-in flow and the per-resource-family authorisation in one run. It exists because the
# gap it documents — "you can sign in and see nothing" — was found by hand and would have been
# found by no other test.
#
#   bash scripts/probes/newcomer-onboarding.sh          # uses /opt/monaca/.env
set -uo pipefail

cd /opt/monaca
set -a
. ./.env
set +a

B="${MONACA_CONSOLE_URL:-https://logto.lincube.top}"
ORG="${MONACA_BFF_DEFAULT_ORG:-acme}"
EMAIL="newcomer-$RANDOM@demo.localhost"
PW="Newcomer-Pass-1!"
J="$(mktemp)"

pass=0
fail=0
ok() { pass=$((pass + 1)); echo "PASS $1"; }
no() { fail=$((fail + 1)); echo "FAIL $1"; }

admin_token() {
  local basic token
  basic=$(printf 'monaca-admin:%s' "$MONACA_BOOTSTRAP_ADMIN_CLIENT_SECRET" | base64 -w0)
  token=$(curl -s -X POST "$B/t/demo/oauth2/token" \
    -H "authorization: Basic $basic" -H 'content-type: application/x-www-form-urlencoded' \
    --data-urlencode 'grant_type=client_credentials' --data-urlencode 'scope=monaca:admin' \
    --data-urlencode "resource=$MONACA_PUBLIC_BASE_URL/v1" | grep -o 'eyJ[A-Za-z0-9._-]*' | head -1)
  printf '%s' "$token"
}

sign_in() {
  local jar="$1" email="$2" password="$3" authurl iid red
  authurl=$(curl -s -c "$jar" -o /dev/null -D - "$B/bff/login" | tr -d '\r' | sed -n 's/^[Ll]ocation: //p')
  iid=$(curl -s -b "$jar" -c "$jar" -o /dev/null -D - "$authurl" | tr -d '\r' |
    sed -n 's/^[Ll]ocation: //p' | sed -n 's/.*interaction=\([^&]*\).*/\1/p')
  red=$(curl -s -b "$jar" -c "$jar" -X POST "$B/t/demo/interaction/$iid/sign-in" \
    -H 'content-type: application/json' \
    -d "{\"email\":\"$email\",\"password\":\"$password\"}" |
    sed -n 's/.*"redirect_to":"\([^"]*\)".*/\1/p')
  curl -s -b "$jar" -c "$jar" -o /dev/null "$red"
}

AT=$(admin_token)
[ -n "$AT" ] && ok "the admin can mint a management token" || { echo "FAIL no admin token"; exit 1; }

# 1. An administrator creates the account.
CREATED=$(curl -s -X POST "$B/v1/accounts" -H "authorization: Bearer $AT" -H 'content-type: application/json' \
  -d "{\"email\":\"$EMAIL\",\"display_name\":\"newcomer\",\"password\":\"$PW\"}")
ACC=$(echo "$CREATED" | grep -o '"id":"acc_[^"]*"' | head -1 | sed 's/.*:"//; s/"//')
[ -n "$ACC" ] && ok "the account is created ($EMAIL)" || { echo "FAIL create: $CREATED"; exit 1; }

# 2. It is added to the organization; the console's Members page does exactly this.
C=$(curl -s -o /dev/null -w '%{http_code}' -X POST "$B/v1/orgs/$ORG/members" \
  -H "authorization: Bearer $AT" -H 'content-type: application/json' \
  -d "{\"account_id\":\"$ACC\",\"role\":\"member\"}")
[ "$C" = "201" ] && ok "the account joins $ORG as a member" || no "join -> $C"

# 3. It can sign in — and the session carries the org.
sign_in "$J" "$EMAIL" "$PW"
SESSION=$(curl -s -b "$J" "$B/bff/session")
echo "$SESSION" | grep -q '"authenticated":true' && ok "the new account signs in" || no "sign-in failed: $SESSION"
echo "$SESSION" | grep -q "\"slug\":\"$ORG\"" && ok "the session carries $ORG" || no "no org in session"

# 4. And is refused for lack of a management role — this is the gap the console surfaced as an
#    empty page until it learned to say so.
C=$(curl -s -b "$J" -o /tmp/nc -w '%{http_code}' "$B/bff/api/clients")
[ "$C" = "403" ] && ok "every list is refused until a role is granted (403)" || no "expected 403, got $C"

# 5. Grant the tenant role the deployment gives to operators.
ROLE=$(curl -s -H "authorization: Bearer $AT" "$B/v1/roles" |
  grep -o '"id":"rol_[^"]*","name":"operator[^"]*"' | head -1 | sed 's/"id":"//; s/".*//')
C=$(curl -s -o /dev/null -w '%{http_code}' -X POST "$B/v1/accounts/$ACC/roles/$ROLE" -H "authorization: Bearer $AT")
[ "$C" = "204" ] && ok "an operator role is granted" || no "assign -> $C"

# 6. The token, not the account, carries roles: sign in again and the same call succeeds.
sign_in "$J" "$EMAIL" "$PW"
C=$(curl -s -b "$J" -o /dev/null -w '%{http_code}' "$B/bff/api/clients")
[ "$C" = "200" ] && ok "the same list now answers 200" || no "after role, still $C"


# The probe creates a real account; it must remove it too. Without this every run of the suite adds
# another fixture to the tenant, and a console full of probe accounts looks exactly like one full of
# real people — which is how cleanup stops happening.
C=$(curl -s -o /dev/null -w '%{http_code}' -X DELETE "$B/v1/accounts/$ACC?confirm=$EMAIL" \
  -H "authorization: Bearer $AT")
[ "$C" = "200" ] && ok "the probe's own account is removed" || no "cleanup -> $C"

rm -f "$J" /tmp/nc
echo "PASS=$pass FAIL=$fail"
[ "$fail" -eq 0 ]
