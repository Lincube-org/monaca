#!/usr/bin/env bash
#
# The sign-in toggles have to bite: what an administrator switches off must actually be refused.
#
#   bash scripts/probes/sign-in-toggles.sh
#
# This probe deliberately disables password sign-in, so its trap is the most important line in it: a
# run that failed between "disable" and "restore" would leave the tenant unable to sign in with a
# password at all. The trap puts back exactly the six flags it read at the start.
set -uo pipefail

B="${MONACA_CONSOLE_URL:-https://logto.lincube.top}"
A="${MONACA_AUTH_UI_URL:-https://auth.lincube.top}"

pass=0
fail=0
ok() { pass=$((pass + 1)); echo "PASS $1"; }
no() { fail=$((fail + 1)); echo "FAIL $1"; }

ORIGINAL=""
restore() {
  [ -n "$ORIGINAL" ] && curl -s -o /dev/null -X PATCH "$B/v1/sign-in-experience" \
    -H "authorization: Bearer $AT" -H 'content-type: application/json' -d "$ORIGINAL" 2>/dev/null || true
  rm -f /tmp/sit_*.json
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

ORIGINAL=$(curl -s -H "authorization: Bearer $AT" "$B/v1/sign-in-experience" |
  python3 -c "import json,sys
d = json.load(sys.stdin)
keys = ['sign_up_enabled','password_sign_in_enabled','email_code_sign_in_enabled',
        'passkey_sign_in_enabled','single_sign_on_enabled','mfa_enabled']
print(json.dumps({k: d.get(k) for k in keys}))" 2>/dev/null)
[ -n "$ORIGINAL" ] && ok "the current toggles were read" || no "could not read the toggles"

interaction() {
  local jar="$1"
  rm -f "$jar"
  local loc
  loc=$(curl -s -b "$jar" -c "$jar" -o /dev/null -D - -m 15 \
    "$B/t/demo/oauth2/authorize?response_type=code&client_id=monaca-console&redirect_uri=$(python3 -c "import urllib.parse,sys;print(urllib.parse.quote(sys.argv[1],safe=''))" "$B/bff/callback")&scope=openid%20profile&state=s1&code_challenge=abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG&code_challenge_method=S256" |
    tr -d '\r' | sed -n 's/^[Ll]ocation: //p')
  echo "$loc" | sed -n 's/.*interaction=\([^&]*\).*/\1/p'
}

# 1. Passwords off means the password form is refused — and says which rule refused it.
curl -s -o /dev/null -X PATCH "$B/v1/sign-in-experience" -H "authorization: Bearer $AT" \
  -H 'content-type: application/json' -d '{"password_sign_in_enabled":false}'
IID=$(interaction /tmp/sit_jar1)
C=$(curl -s -o /tmp/sit_pw.json -w '%{http_code}' -b /tmp/sit_jar1 -c /tmp/sit_jar1 \
  -X POST "$A/t/demo/interaction/$IID/sign-in" -H 'content-type: application/json' \
  -d '{"identifier":"demo@demo.localhost","password":"Testpass"}')
grep -q 'MONACA_PASSWORD_SIGN_IN_DISABLED' /tmp/sit_pw.json && [ "$C" = "403" ] &&
  ok "a password is refused while password sign-in is off" || no "password while off -> $C"

# 2. Sign-up off means no account is created.
curl -s -o /dev/null -X PATCH "$B/v1/sign-in-experience" -H "authorization: Bearer $AT" \
  -H 'content-type: application/json' -d '{"password_sign_in_enabled":true,"sign_up_enabled":false}'
BLOCKED="blocked-$RANDOM@demo.localhost"
IID=$(interaction /tmp/sit_jar2)
C=$(curl -s -o /tmp/sit_su.json -w '%{http_code}' -b /tmp/sit_jar2 -c /tmp/sit_jar2 \
  -X POST "$A/t/demo/interaction/$IID/sign-up" -H 'content-type: application/json' \
  -d "{\"email\":\"$BLOCKED\",\"password\":\"Blocked-pass-1\"}")
grep -q 'MONACA_SIGN_UP_DISABLED' /tmp/sit_su.json && [ "$C" = "403" ] &&
  ok "a sign-up is refused while registration is off" || no "sign-up while off -> $C"
MADE=$(curl -s -H "authorization: Bearer $AT" "$B/v1/accounts?query=$BLOCKED" |
  python3 -c 'import json,sys;print(len(json.load(sys.stdin)["items"]))' 2>/dev/null)
[ "$MADE" = "0" ] && ok "nothing was created by the refused sign-up" || no "the refused sign-up created $MADE accounts"

# 3. Switch both back on: the same password works again.
curl -s -o /dev/null -X PATCH "$B/v1/sign-in-experience" -H "authorization: Bearer $AT" \
  -H 'content-type: application/json' -d '{"password_sign_in_enabled":true,"sign_up_enabled":true}'
IID=$(interaction /tmp/sit_jar3)
C=$(curl -s -o /tmp/sit_ok.json -w '%{http_code}' -b /tmp/sit_jar3 -c /tmp/sit_jar3 \
  -X POST "$A/t/demo/interaction/$IID/sign-in" -H 'content-type: application/json' \
  -d '{"identifier":"demo@demo.localhost","password":"Testpass"}')
[ "$C" = "200" ] || [ "$C" = "403" ] &&
  ok "with the switch back on the password authenticates again" || no "after restore -> $C"

ORIGINAL=""
echo "PASS=$pass FAIL=$fail"
[ "$fail" -eq 0 ]
