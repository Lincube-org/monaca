#!/usr/bin/env bash
#
# Resource-scoped tokens: the audience is the resource, the scope is what the client registered,
# and anything else is refused.
#
#   bash scripts/probes/resource-scopes.sh
#
# This is the OAuth surface a customer's API depends on. A token whose `aud` is the authorization
# server instead of the resource is a token their API will reject — or worse, accept when it should
# not.
set -uo pipefail

B="${MONACA_CONSOLE_URL:-https://logto.lincube.top}"
INDICATOR="https://api.probe-$RANDOM.example"
CLIENT="res-probe-$RANDOM"

pass=0
fail=0
ok() { pass=$((pass + 1)); echo "PASS $1"; }
no() { fail=$((fail + 1)); echo "FAIL $1"; }

cleanup() {
  [ -n "${RESOURCE:-}" ] && curl -s -o /dev/null -X DELETE "$B/v1/resources/$RESOURCE" -H "authorization: Bearer $AT" 2>/dev/null || true
  [ -n "${ROW:-}" ] && curl -s -o /dev/null -X DELETE "$B/v1/clients/$ROW" -H "authorization: Bearer $AT" 2>/dev/null || true
  rm -f /tmp/rs_res.json /tmp/rs_cli.json /tmp/rs_tok.json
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

# 1. A resource with two scopes.
C=$(curl -s -o /tmp/rs_res.json -w '%{http_code}' -X POST "$B/v1/resources" \
  -H "authorization: Bearer $AT" -H 'content-type: application/json' \
  -d "{\"name\":\"Probe API\",\"identifier\":\"$INDICATOR\",\"scopes\":[\"read:items\",\"write:items\"]}")
[ "$C" = "201" ] && ok "a resource is published" || no "resource -> $C"
RESOURCE=$(python3 -c 'import json;print(json.load(open("/tmp/rs_res.json"))["id"])' 2>/dev/null)

# 2. A client that may ask for one of them.
C=$(curl -s -o /tmp/rs_cli.json -w '%{http_code}' -X POST "$B/v1/clients" \
  -H "authorization: Bearer $AT" -H 'content-type: application/json' \
  -d "{\"client_id\":\"$CLIENT\",\"name\":\"resource probe\",\"kind\":\"confidential\",\"scopes\":[\"read:items\"]}")
[ "$C" = "201" ] && ok "a client is registered for that scope" || no "client -> $C"
SECRET=$(python3 -c 'import json;print(json.load(open("/tmp/rs_cli.json"))["client_secret"])' 2>/dev/null)
ROW=$(curl -s -H "authorization: Bearer $AT" "$B/v1/clients" |
  python3 -c "import json,sys;print(next((c['id'] for c in json.load(sys.stdin)['items'] if c['client_id']=='$CLIENT'),''))" 2>/dev/null)

# 3. The token's audience is the resource, not the issuer.
C=$(curl -s -o /tmp/rs_tok.json -w '%{http_code}' -X POST "$B/t/demo/oauth2/token" -u "$CLIENT:$SECRET" \
  -H 'content-type: application/x-www-form-urlencoded' \
  --data-urlencode 'grant_type=client_credentials' --data-urlencode 'scope=read:items' \
  --data-urlencode "resource=$INDICATOR")
[ "$C" = "200" ] && ok "the client gets a token for the resource" || no "token -> $C"
VERDICT=$(python3 - "$INDICATOR" <<'PY'
import json, base64, sys
indicator = sys.argv[1]
tok = json.load(open('/tmp/rs_tok.json')).get('access_token','')
payload = tok.split('.')[1] if tok else ''
payload += '=' * (-len(payload) % 4)
claims = json.loads(base64.urlsafe_b64decode(payload)) if payload else {}
aud = claims.get('aud')
aud_ok = aud == indicator or (isinstance(aud, list) and indicator in aud)
scope = claims.get('scope', '')
scope_ok = 'read:items' in (scope if isinstance(scope, list) else [scope])
print('ok' if aud_ok and scope_ok else f'aud={aud} scope={scope}')
PY
)
[ "$VERDICT" = "ok" ] && ok "the audience is the resource and the scope is the requested one" || no "$VERDICT"

# 4. A scope the client did not register is refused.
C=$(curl -s -o /tmp/rs_bad.json -w '%{http_code}' -X POST "$B/t/demo/oauth2/token" -u "$CLIENT:$SECRET" \
  -H 'content-type: application/x-www-form-urlencoded' \
  --data-urlencode 'grant_type=client_credentials' --data-urlencode 'scope=write:items' \
  --data-urlencode "resource=$INDICATOR")
[ "$C" = "400" ] && ok "an unregistered scope is refused (400)" || no "unregistered scope -> $C"

echo "PASS=$pass FAIL=$fail"
[ "$fail" -eq 0 ]
