#!/usr/bin/env bash
#
# Discovery and CORS — the two things a relying party hits before it can even start a flow.
#
#   bash scripts/probes/discovery-cors.sh
#
# The CORS rule is per application: the preflight carries no client_id, so the server answers from
# the union of every client's allowed origins. That means "no header for an unknown origin" is
# correct behaviour, not a bug — this asserts both halves, because a probe that only checks the
# rejection would pass on a server that never allows anything.
set -uo pipefail

B="${MONACA_CONSOLE_URL:-https://logto.lincube.top}"
TENANT="${TENANT:-demo}"
ORIGIN="https://cors-probe-$RANDOM.example"
CLIENT="cors-probe-$RANDOM"

pass=0
fail=0
ok() { pass=$((pass + 1)); echo "PASS $1"; }
no() { fail=$((fail + 1)); echo "FAIL $1"; }

cd /opt/monaca
set -a
. ./.env
set +a
BASIC=$(printf 'monaca-admin:%s' "$MONACA_BOOTSTRAP_ADMIN_CLIENT_SECRET" | base64 -w0)
AT=$(curl -s -X POST "$B/t/$TENANT/oauth2/token" -H "authorization: Basic $BASIC" \
  -H 'content-type: application/x-www-form-urlencoded' \
  --data-urlencode 'grant_type=client_credentials' --data-urlencode 'scope=monaca:admin' \
  --data-urlencode "resource=$MONACA_PUBLIC_BASE_URL/v1" | grep -o 'eyJ[A-Za-z0-9._-]*' | head -1)

# 1. Discovery names an issuer and a JWKS that actually resolves.
DISC=$(curl -s -m 10 "$B/t/$TENANT/.well-known/openid-configuration")
ISSUER=$(echo "$DISC" | python3 -c 'import json,sys; print(json.load(sys.stdin).get("issuer",""))' 2>/dev/null)
JWKS=$(echo "$DISC" | python3 -c 'import json,sys; print(json.load(sys.stdin).get("jwks_uri",""))' 2>/dev/null)
[ -n "$ISSUER" ] && ok "discovery names an issuer" || no "no issuer in the discovery document"
if [ -n "$JWKS" ]; then
  # The document's own jwks_uri, not a path we guess — the two disagreed once.
  KEYS=$(curl -s -m 10 "$JWKS")
  echo "$KEYS" | grep -q '"keys"' && ok "the advertised jwks_uri serves keys" || no "jwks_uri $JWKS served: $(echo "$KEYS" | head -c 80)"
else
  no "discovery has no jwks_uri"
fi

# 2. An origin nobody registered gets no permission.
PRE=$(curl -s -D - -o /dev/null -m 10 -X OPTIONS "$B/t/$TENANT/oauth2/token" \
  -H "Origin: https://nobody-registered-this.example" -H 'Access-Control-Request-Method: POST')
echo "$PRE" | grep -qi 'access-control-allow-origin' && no "an unknown origin was allowed" || ok "an unregistered origin is refused"

# 3. An origin registered on a client is allowed.
CREATED=$(curl -s -o /dev/null -w '%{http_code}' -X POST "$B/v1/clients" \
  -H "authorization: Bearer $AT" -H 'content-type: application/json' \
  -d "{\"client_id\":\"$CLIENT\",\"name\":\"cors probe\",\"kind\":\"public\",\"redirect_uris\":[\"$ORIGIN/cb\"],\"scopes\":[\"openid\"],\"cors_allowed_origins\":[\"$ORIGIN\"]}")
[ "$CREATED" = "201" ] && ok "the probe registers an application with a CORS origin" || no "client create -> $CREATED"
PRE=$(curl -s -D - -o /dev/null -m 10 -X OPTIONS "$B/t/$TENANT/oauth2/token" \
  -H "Origin: $ORIGIN" -H 'Access-Control-Request-Method: POST')
echo "$PRE" | grep -qi "access-control-allow-origin: $ORIGIN" && ok "a registered origin is allowed" || no "registered origin refused: $(echo "$PRE" | grep -i access-control | head -2)"

# 4. Clean up: the row id, not the client_id.
ROW=$(curl -s -H "authorization: Bearer $AT" "$B/v1/clients" |
  python3 -c "import json,sys; print(next((c['id'] for c in json.load(sys.stdin)['items'] if c['client_id']=='$CLIENT'), ''))")
if [ -n "$ROW" ]; then
  C=$(curl -s -o /dev/null -w '%{http_code}' -X DELETE "$B/v1/clients/$ROW" -H "authorization: Bearer $AT")
  [ "$C" = "204" ] && ok "the probe removes its own application" || no "cleanup -> $C"
fi

echo "PASS=$pass FAIL=$fail"
[ "$fail" -eq 0 ]
