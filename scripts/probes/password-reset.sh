#!/usr/bin/env bash
#
# Forgot password, all the way through: request a code, read it from the capture sink, set a new
# password, and prove the old one stopped working.
#
# The middle of this flow is mail, which no unit test can assert and no console click can show —
# so it is checked by reading the message the deployment actually sent.
#
# Requires the demo mail sink (see docs/handoff.md) and /opt/monaca/.env:
#
#   bash scripts/probes/password-reset.sh
set -uo pipefail

cd /opt/monaca
set -a
. ./.env
set +a

B="${MONACA_CONSOLE_URL:-https://logto.lincube.top}"
ORG="${MONACA_BFF_DEFAULT_ORG:-acme}"
SINK="${SMTP_SINK_CONTAINER:-monaca-smtp-sink}"
EMAIL="reset-$RANDOM@demo.localhost"
OLD="Old-Passw0rd-1!"
NEW="New-Passw0rd-2!"

pass=0
fail=0
ok() { pass=$((pass + 1)); echo "PASS $1"; }
no() { fail=$((fail + 1)); echo "FAIL $1"; }

admin_token() {
  local basic
  basic=$(printf 'monaca-admin:%s' "$MONACA_BOOTSTRAP_ADMIN_CLIENT_SECRET" | base64 -w0)
  curl -s -X POST "$B/t/demo/oauth2/token" -H "authorization: Basic $basic" \
    -H 'content-type: application/x-www-form-urlencoded' \
    --data-urlencode 'grant_type=client_credentials' --data-urlencode 'scope=monaca:admin' \
    --data-urlencode "resource=$MONACA_PUBLIC_BASE_URL/v1" | grep -o 'eyJ[A-Za-z0-9._-]*' | head -1
}

sign_in_status() {
  local email="$1" password="$2" jar authurl iid
  jar=$(mktemp)
  authurl=$(curl -s -c "$jar" -o /dev/null -D - "$B/bff/login" | tr -d '\r' | sed -n 's/^[Ll]ocation: //p')
  iid=$(curl -s -b "$jar" -c "$jar" -o /dev/null -D - "$authurl" | tr -d '\r' |
    sed -n 's/^[Ll]ocation: //p' | sed -n 's/.*interaction=\([^&]*\).*/\1/p')
  curl -s -b "$jar" -c "$jar" -o /dev/null -w '%{http_code}' -X POST "$B/t/demo/interaction/$iid/sign-in" \
    -H 'content-type: application/json' \
    -d "{\"email\":\"$email\",\"password\":\"$password\"}"
  rm -f "$jar"
}

AT=$(admin_token)
[ -n "$AT" ] && ok "the admin can mint a management token" || { echo "FAIL no admin token"; exit 1; }

CREATED=$(curl -s -X POST "$B/v1/accounts" -H "authorization: Bearer $AT" -H 'content-type: application/json' \
  -d "{\"email\":\"$EMAIL\",\"display_name\":\"reset\",\"password\":\"$OLD\"}")
ACC=$(echo "$CREATED" | grep -o '"id":"acc_[^"]*"' | head -1 | sed 's/.*:"//; s/"//')
[ -n "$ACC" ] && ok "the account exists ($EMAIL)" || { echo "FAIL create: $CREATED"; exit 1; }

# The sign-in surface is org-scoped: an account that belongs to no organization cannot finish any
# interaction, reset included. Joining first is what the Members page does.
C=$(curl -s -o /dev/null -w '%{http_code}' -X POST "$B/v1/orgs/$ORG/members" \
  -H "authorization: Bearer $AT" -H 'content-type: application/json' \
  -d "{\"account_id\":\"$ACC\",\"role\":\"member\"}")
[ "$C" = "201" ] && ok "the account joins $ORG" || no "join -> $C"

# 1. Ask for a reset code from an unauthenticated interaction.
JAR=$(mktemp)
AUTHURL=$(curl -s -c "$JAR" -o /dev/null -D - "$B/bff/login" | tr -d '\r' | sed -n 's/^[Ll]ocation: //p')
IID=$(curl -s -b "$JAR" -c "$JAR" -o /dev/null -D - "$AUTHURL" | tr -d '\r' |
  sed -n 's/^[Ll]ocation: //p' | sed -n 's/.*interaction=\([^&]*\).*/\1/p')
C=$(curl -s -b "$JAR" -o /dev/null -w '%{http_code}' -X POST "$B/t/demo/interaction/$IID/password/forgot" \
  -H 'content-type: application/json' -d "{\"email\":\"$EMAIL\"}")
[ "$C" = "200" ] && ok "a reset code is requested" || no "forgot -> $C"

# 2. The code has to arrive by mail. Read what the deployment actually sent, newest first.
sleep 5
LATEST=$(docker exec "$SINK" sh -c 'ls -t /tmp/mailbox/*.eml 2>/dev/null | head -1')
CODE=$(docker exec "$SINK" sh -c "grep -ho '[0-9]\\{6\\}' \"$LATEST\" 2>/dev/null | head -1")
[ -n "$CODE" ] && ok "the mail carries a code ($CODE)" || no "no code in $LATEST"

TO="$(docker exec "$SINK" sh -c "grep -i '^To:' \"$LATEST\" 2>/dev/null")"
echo "$TO" | grep -qi "$EMAIL" && ok "it was addressed to the account" || no "wrong recipient: $TO"

# 3. Set the new password.
C=$(curl -s -b "$JAR" -o /tmp/pr -w '%{http_code}' -X POST "$B/t/demo/interaction/$IID/password/reset" \
  -H 'content-type: application/json' \
  -d "{\"email\":\"$EMAIL\",\"code\":\"$CODE\",\"password\":\"$NEW\"}")
[ "$C" = "200" ] && ok "the new password is accepted" || no "reset -> $C $(head -c 120 /tmp/pr)"

# 4. And the old one is not.
C=$(sign_in_status "$EMAIL" "$OLD")
[ "$C" != "200" ] && ok "the old password no longer signs in ($C)" || no "old password still works"

C=$(sign_in_status "$EMAIL" "$NEW")
[ "$C" = "200" ] && ok "the new password signs in" || no "new password -> $C"


# The probe creates a real account; it must remove it too. Without this every run of the suite adds
# another fixture to the tenant, and a console full of probe accounts looks exactly like one full of
# real people — which is how cleanup stops happening.
C=$(curl -s -o /dev/null -w '%{http_code}' -X DELETE "$B/v1/accounts/$ACC?confirm=$EMAIL" \
  -H "authorization: Bearer $AT")
[ "$C" = "200" ] && ok "the probe's own account is removed" || no "cleanup -> $C"

rm -f "$JAR" /tmp/pr
echo "PASS=$pass FAIL=$fail"
[ "$fail" -eq 0 ]
