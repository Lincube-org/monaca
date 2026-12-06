#!/usr/bin/env bash
#
# The OAuth authorization-code flow, end to end: authorize, sign in, exchange the code for a token,
# call userinfo with it, and prove the code cannot be used twice.
#
# This is the product's core promise — that an application can put a person through sign-in and get
# a verifiable token back. Every part of it has unit tests; none of them prove the parts join up.
#
#   bash scripts/probes/oauth-code-flow.sh
set -uo pipefail

B="${MONACA_CONSOLE_URL:-https://logto.lincube.top}"
EMAIL="${EMAIL:-demo@demo.localhost}"
PASSWORD="${PASSWORD:-Testpass}"
# The console client is confidential (the BFF holds its secret), so the probe registers its own
# public client and removes it again — PKCE is the whole point of the flow being tested.
CLIENT="flow-$RANDOM"
REDIRECT="http://127.0.0.1:18081/cb"


pass=0
fail=0
ok() { pass=$((pass + 1)); echo "PASS $1"; }
no() { fail=$((fail + 1)); echo "FAIL $1"; head -c 160 /tmp/ocf.out 2>/dev/null; echo; }

cd /opt/monaca
set -a
. ./.env
set +a
BASIC=$(printf 'monaca-admin:%s' "$MONACA_BOOTSTRAP_ADMIN_CLIENT_SECRET" | base64 -w0)
ADMIN=$(curl -s -X POST "$B/t/demo/oauth2/token" -H "authorization: Basic $BASIC" \
  -H 'content-type: application/x-www-form-urlencoded' \
  --data-urlencode 'grant_type=client_credentials' --data-urlencode 'scope=monaca:admin' \
  --data-urlencode "resource=$MONACA_PUBLIC_BASE_URL/v1" | grep -o 'eyJ[A-Za-z0-9._-]*' | head -1)
REGISTERED=$(curl -s -o /tmp/ocf.client -w '%{http_code}' -X POST "$B/v1/clients" \
  -H "authorization: Bearer $ADMIN" -H 'content-type: application/json' \
  -d "{\"client_id\":\"$CLIENT\",\"name\":\"flow probe\",\"kind\":\"public\",\"redirect_uris\":[\"$REDIRECT\"],\"scopes\":[\"openid\",\"profile\",\"email\"]}")
[ "$REGISTERED" = "201" ] && ok "the probe registers its own public client" || no "client registration -> $REGISTERED"
# DELETE /v1/clients/{id} takes the row id (`cli_…`), not the `client_id` string. Using the latter
# returned 400 and the probe left every client it ever created behind — which is how three
# "flow probe" clients ended up in the demo tenant.
CLIENT_ROW=$(grep -o '"id":"cli_[^"]*"' /tmp/ocf.client | head -1 | sed 's/.*:"//; s/"//')

JAR=$(mktemp)
VERIFIER=$(openssl rand -base64 48 | tr -d '\n=+/' | cut -c1-64)
CHALLENGE=$(printf '%s' "$VERIFIER" | openssl dgst -sha256 -binary | openssl base64 -A | tr '+/' '-_' | tr -d '=')

# 1. authorize — the client sends a PKCE challenge and gets bounced to sign-in.
AUTH="$B/t/demo/oauth2/authorize?response_type=code&client_id=$CLIENT&redirect_uri=$(printf '%s' "$REDIRECT" | sed 's|:|%3A|g; s|/|%2F|g')&scope=openid%20profile%20email&state=probe&code_challenge=$CHALLENGE&code_challenge_method=S256"
LOC=$(curl -s -c "$JAR" -o /dev/null -D - "$AUTH" | tr -d '\r' | sed -n 's/^[Ll]ocation: //p')
echo "$LOC" | grep -q 'interaction=' && ok "authorize hands off to the sign-in page" || no "authorize: $LOC"

# PKCE is not optional for a public client: without a challenge the code is redeemable by whoever
# intercepts it, because there is no secret to present. The refusal must arrive as an error redirect
# (the redirect_uri is already validated at that point), keeping the state echoed.
NO_PKCE=$(curl -s -o /dev/null -D - "$B/t/demo/oauth2/authorize?response_type=code&client_id=$CLIENT&redirect_uri=$(printf '%s' "$REDIRECT" | sed 's|:|%3A|g; s|/|%2F|g')&scope=openid&state=probe" |
  tr -d '\r' | sed -n 's/^[Ll]ocation: //p')
echo "$NO_PKCE" | grep -q 'error=invalid_request' && ok "a public client without PKCE is refused" || no "no-PKCE authorize: $NO_PKCE"

# An unregistered redirect_uri must never be redirected to — a 400 keeps the address out of an
# attacker's hands.
BAD_REDIRECT=$(curl -s -o /dev/null -w '%{http_code}' "$B/t/demo/oauth2/authorize?response_type=code&client_id=$CLIENT&redirect_uri=https%3A%2F%2Fevil.example%2Fcb&scope=openid&state=x&code_challenge=$CHALLENGE&code_challenge_method=S256")
[ "$BAD_REDIRECT" = "400" ] && ok "an unregistered redirect_uri is refused, not redirected to" || no "unregistered redirect -> $BAD_REDIRECT"

# 2. sign in at that interaction.
IID=$(echo "$LOC" | sed -n 's/.*interaction=\([^&]*\).*/\1/p')
RED=$(curl -s -b "$JAR" -c "$JAR" -X POST "$B/t/demo/interaction/$IID/sign-in" \
  -H 'content-type: application/json' \
  -d "{\"email\":\"$EMAIL\",\"password\":\"$PASSWORD\"}" |
  sed -n 's/.*"redirect_to":"\([^"]*\)".*/\1/p')
echo "$RED" | grep -q 'code=' && ok "sign-in returns a code on the redirect" || no "sign-in: $RED"

# 3. exchange the code, proving the PKCE verifier.
CODE=$(echo "$RED" | sed -n 's/.*[?&]code=\([^&]*\).*/\1/p')
curl -s -o /tmp/ocf.tok -X POST "$B/t/demo/oauth2/token" \
  -H 'content-type: application/x-www-form-urlencoded' \
  --data-urlencode 'grant_type=authorization_code' \
  --data-urlencode "code=$CODE" \
  --data-urlencode "redirect_uri=$REDIRECT" \
  --data-urlencode "client_id=$CLIENT" \
  --data-urlencode "code_verifier=$VERIFIER"
AT=$(grep -o '"access_token":"[^"]*"' /tmp/ocf.tok | head -1 | sed 's/.*:"//; s/"//')
[ -n "$AT" ] && ok "the code exchanges for an access token" || { no "token exchange"; head -c 200 /tmp/ocf.tok; echo; }
grep -q '"id_token"' /tmp/ocf.tok && ok "an ID token comes with it" || no "no id_token"

# 4. the token actually works against userinfo.
curl -s -o /tmp/ocf.ui -H "authorization: Bearer $AT" "$B/t/demo/oauth2/userinfo"
grep -q '"email"' /tmp/ocf.ui && ok "userinfo answers with the account" || { no "userinfo"; head -c 200 /tmp/ocf.ui; echo; }
grep -qi "$EMAIL" /tmp/ocf.ui && ok "it is the account that signed in" || no "wrong subject: $(head -c 120 /tmp/ocf.ui)"

# 5. and the code cannot be replayed.
C=$(curl -s -o /tmp/ocf.reuse -w '%{http_code}' -X POST "$B/t/demo/oauth2/token" \
  -H 'content-type: application/x-www-form-urlencoded' \
  --data-urlencode 'grant_type=authorization_code' \
  --data-urlencode "code=$CODE" \
  --data-urlencode "redirect_uri=$REDIRECT" \
  --data-urlencode "client_id=$CLIENT" \
  --data-urlencode "code_verifier=$VERIFIER")
[ "$C" != "200" ] && ok "the same code cannot be redeemed twice ($C)" || no "code was reusable"

# 6. a wrong verifier is refused: the PKCE proof is what binds the code to this client.
JAR2=$(mktemp)
LOC2=$(curl -s -c "$JAR2" -o /dev/null -D - "$AUTH" | tr -d '\r' | sed -n 's/^[Ll]ocation: //p')
IID2=$(echo "$LOC2" | sed -n 's/.*interaction=\([^&]*\).*/\1/p')
RED2=$(curl -s -b "$JAR2" -c "$JAR2" -X POST "$B/t/demo/interaction/$IID2/sign-in" \
  -H 'content-type: application/json' \
  -d "{\"email\":\"$EMAIL\",\"password\":\"$PASSWORD\"}" |
  sed -n 's/.*"redirect_to":"\([^"]*\)".*/\1/p')
CODE2=$(echo "$RED2" | sed -n 's/.*[?&]code=\([^&]*\).*/\1/p')
C=$(curl -s -o /tmp/ocf.bad -w '%{http_code}' -X POST "$B/t/demo/oauth2/token" \
  -H 'content-type: application/x-www-form-urlencoded' \
  --data-urlencode 'grant_type=authorization_code' \
  --data-urlencode "code=$CODE2" \
  --data-urlencode "redirect_uri=$REDIRECT" \
  --data-urlencode "client_id=$CLIENT" \
  --data-urlencode "code_verifier=wrongverifierwrongverifierwrongverifierwrongverifier")
[ "$C" != "200" ] && ok "a wrong PKCE verifier is refused ($C)" || no "wrong verifier accepted"

CLEANED=$(curl -s -o /dev/null -w '%{http_code}' -X DELETE "$B/v1/clients/$CLIENT_ROW" -H "authorization: Bearer $ADMIN")
[ "$CLEANED" = "204" ] && ok "the probe removes its own client" || no "client cleanup -> $CLEANED"
rm -f "$JAR" "$JAR2" /tmp/ocf.*
echo "PASS=$pass FAIL=$fail"
[ "$fail" -eq 0 ]
