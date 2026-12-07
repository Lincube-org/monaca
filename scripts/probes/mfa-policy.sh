#!/usr/bin/env bash
#
# A mandatory MFA policy has to stop the sign-in at enrollment, not issue a code.
#
#   bash scripts/probes/mfa-policy.sh
#
# The policy is tenant-wide and the demo account has no second factor, so this probe walks the one
# account the deployment has: with `mandatory` the password step answers "enrol first"; with
# `user_controlled` it hands out an authorization code as usual.
#
# Its trap restores the policy it found — a run that died between the two halves would otherwise leave
# every future sign-in stuck on an enrollment step.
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
    -H "authorization: Bearer $AT" -H 'content-type: application/json' \
    -d "{\"mfa_policy\":\"$ORIGINAL\"}" 2>/dev/null || true
  rm -f /tmp/mfa_*.json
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
  python3 -c 'import json,sys;print(json.load(sys.stdin).get("mfa_policy",""))' 2>/dev/null)
[ "$ORIGINAL" = "user_controlled" ] && ok "the policy starts user-controlled" || no "unexpected starting policy: $ORIGINAL"

# Sign in and report what the interaction says: a code, or an enrollment step.
sign_in() {
  local jar="/tmp/mfa_jar_$1"
  rm -f "$jar"
  local loc iid
  loc=$(curl -s -b "$jar" -c "$jar" -o /dev/null -D - -m 15 \
    "$B/t/demo/oauth2/authorize?response_type=code&client_id=monaca-console&redirect_uri=$(python3 -c "import urllib.parse,sys;print(urllib.parse.quote(sys.argv[1],safe=''))" "$B/bff/callback")&scope=openid%20profile&state=s1&code_challenge=abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG&code_challenge_method=S256" |
    tr -d '\r' | sed -n 's/^[Ll]ocation: //p')
  iid=$(echo "$loc" | sed -n 's/.*interaction=\([^&]*\).*/\1/p')
  curl -s -o /tmp/mfa_answer_$1.json -b "$jar" -c "$jar" \
    -X POST "$A/t/demo/interaction/$iid/sign-in" -H 'content-type: application/json' \
    -d '{"identifier":"demo@demo.localhost","password":"Testpass"}'
}

# 1. Mandatory: the password is accepted, but the flow parks on enrollment.
curl -s -o /dev/null -X PATCH "$B/v1/sign-in-experience" -H "authorization: Bearer $AT" \
  -H 'content-type: application/json' -d '{"mfa_policy":"mandatory"}'
sign_in strict > /dev/null
grep -q '"mfa_enrollment_required":true' /tmp/mfa_answer_strict.json &&
  ok "a mandatory policy stops the sign-in at enrollment" || no "no enrollment: $(head -c 120 /tmp/mfa_answer_strict.json)"
FACTORS=$(python3 -c 'import json;print(",".join(json.load(open("/tmp/mfa_answer_strict.json")).get("factors",[])))' 2>/dev/null)
[ "$FACTORS" = "totp" ] && ok "it names the factor it wants ($FACTORS)" || no "factors: $FACTORS"
grep -q '"redirect_to"' /tmp/mfa_answer_strict.json &&
  no "a code was issued despite the mandatory policy" ||
  ok "no authorization code is issued while enrollment is pending"

# 2. Back to user-controlled: the same credentials finish the flow.
curl -s -o /dev/null -X PATCH "$B/v1/sign-in-experience" -H "authorization: Bearer $AT" \
  -H 'content-type: application/json' -d '{"mfa_policy":"user_controlled"}'
sign_in loose > /dev/null
grep -q '"redirect_to".*code=' /tmp/mfa_answer_loose.json &&
  ok "with user control the same credentials issue a code again" || no "no code: $(head -c 120 /tmp/mfa_answer_loose.json)"

ORIGINAL=""
echo "PASS=$pass FAIL=$fail"
[ "$fail" -eq 0 ]
