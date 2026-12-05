#!/usr/bin/env bash
set -uo pipefail
cd /w
export MONACA_ENV=ci MONACA_PUBLIC_BASE_URL=http://127.0.0.1:18081 MONACA_AUTH_UI_URL=http://localhost:5174
export MONACA_CONTROL_DATABASE_URL="postgres://postgres:e2epass@monaca-e2e-pg:5432/monaca_control"
export MONACA_ADMIN_DATABASE_URL="postgres://postgres:e2epass@monaca-e2e-pg:5432/postgres"
export MONACA_APP_DB_USER=monaca_app MONACA_APP_DB_PASSWORD=monaca_app_e2e
export MONACA_APP_DATABASE_URL="postgres://monaca_app:monaca_app_e2e@monaca-e2e-pg:5432/monaca_control"
export MONACA_DEV_KEK=00000000000000000000000000000000000000000000000000000000000000ff
export MONACA_INTERNAL_SECRET=e2e-internal-secret
export MONACA_BOOTSTRAP_ADMIN_EMAIL=admin@demo.localhost MONACA_BOOTSTRAP_ADMIN_PASSWORD=monaca-dev-password
export MONACA_BOOTSTRAP_ADMIN_CLIENT_SECRET=dev-admin-client-secret MONACA_CONSOLE_CLIENT_SECRET=dev-console-client-secret
./monaca-server migrate >/tmp/m.log 2>&1 && ./monaca-server bootstrap >/tmp/b.log 2>&1
MONACA_SERVER_ADDR=127.0.0.1:18081 setsid nohup ./monaca-server serve >/tmp/a.log 2>&1 < /dev/null &
A=$!
MONACA_SERVER_ADDR=127.0.0.1:18082 setsid nohup ./monaca-server serve >/tmp/b2.log 2>&1 < /dev/null &
Bsrv=$!
trap 'kill $A $Bsrv 2>/dev/null || true' EXIT
for i in $(seq 1 40); do curl -sf -m 2 http://127.0.0.1:18081/healthz >/dev/null 2>&1 && curl -sf -m 2 http://127.0.0.1:18082/healthz >/dev/null 2>&1 && break; sleep 1; done
ONE=http://127.0.0.1:18081; TWO=http://127.0.0.1:18082
P=0; F=0
ok(){ P=$((P+1)); echo "PASS $1"; }
no(){ F=$((F+1)); echo "FAIL $1"; head -c 160 /tmp/body 2>/dev/null; echo; }
BASIC=$(printf "monaca-admin:%s" "$MONACA_BOOTSTRAP_ADMIN_CLIENT_SECRET" | base64 -w0)
AT=$(curl -s -X POST $ONE/t/demo/oauth2/token -H "authorization: Basic $BASIC" -H "content-type: application/x-www-form-urlencoded" --data-urlencode "grant_type=client_credentials" --data-urlencode "scope=monaca:admin" --data-urlencode "resource=$ONE/v1" | grep -o "eyJ[A-Za-z0-9._-]*" | head -1)
A="authorization: Bearer $AT"; J="content-type: application/json"
echo "=== mint an API key on instance A ==="
C=$(curl -s -o /tmp/k -w "%{http_code}" -X POST "$ONE/v1/api-keys" -H "$A" -H "$J" -d "{\"name\":\"revoke-$RANDOM\",\"scopes\":[\"monaca:admin:clients\"],\"access_tier\":\"read\"}")
echo "  create=$C"
KEY=$(grep -o "\"key\":\"[^\"]*\"" /tmp/k | sed "s/.*:\"//;s/\"//")
ID=$(grep -o "\"id\":\"[^\"]*\"" /tmp/k | head -1 | sed "s/.*:\"//;s/\"//")
echo "  key=${KEY:0:12}... id=$ID"
[ -n "$KEY" ] && ok "P: the key is minted" || no "P: no key"
echo "=== both instances accept it ==="
C1=$(curl -s -o /dev/null -w "%{http_code}" -H "authorization: Bearer $KEY" "$ONE/v1/clients")
C2=$(curl -s -o /dev/null -w "%{http_code}" -H "authorization: Bearer $KEY" "$TWO/v1/clients")
echo "  A=$C1 B=$C2"
[ "$C1" = "200" ] && [ "$C2" = "200" ] && ok "P: both instances serve the key" || no "P: expected 200 on both, got $C1/$C2"
echo "=== revoke on A, then ask B immediately ==="
D=$(curl -s -o /dev/null -w "%{http_code}" -X DELETE "$ONE/v1/api-keys/$ID" -H "$A")
echo "  delete=$D"
B2=$(curl -s -o /tmp/body -w "%{http_code}" -H "authorization: Bearer $KEY" "$TWO/v1/clients")
echo "  B after revoke (no wait) = $B2 $(head -c 90 /tmp/body)"
[ "$B2" = "401" ] && ok "P: revocation reaches the other instance with zero staleness" || no "P: B returned $B2"
A2=$(curl -s -o /dev/null -w "%{http_code}" -H "authorization: Bearer $KEY" "$ONE/v1/clients")
[ "$A2" = "401" ] && ok "P: the revoking instance refuses it too" || no "P: A returned $A2"
echo "PASS=$P FAIL=$F"