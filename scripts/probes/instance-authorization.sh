#!/usr/bin/env bash
set -uo pipefail
cd /w
export MONACA_ENV=ci MONACA_SERVER_ADDR=127.0.0.1:18081 MONACA_PUBLIC_BASE_URL=http://127.0.0.1:18081
export MONACA_AUTH_UI_URL=http://localhost:5174
export MONACA_CONTROL_DATABASE_URL="postgres://postgres:e2epass@monaca-e2e-pg:5432/monaca_control"
export MONACA_ADMIN_DATABASE_URL="postgres://postgres:e2epass@monaca-e2e-pg:5432/postgres"
export MONACA_APP_DB_USER=monaca_app MONACA_APP_DB_PASSWORD=monaca_app_e2e
export MONACA_APP_DATABASE_URL="postgres://monaca_app:monaca_app_e2e@monaca-e2e-pg:5432/monaca_control"
export MONACA_DEV_KEK=00000000000000000000000000000000000000000000000000000000000000ff
export MONACA_INTERNAL_SECRET=e2e-internal-secret
export MONACA_BOOTSTRAP_ADMIN_EMAIL=admin@demo.localhost MONACA_BOOTSTRAP_ADMIN_PASSWORD=monaca-dev-password
export MONACA_BOOTSTRAP_ADMIN_CLIENT_SECRET=dev-admin-client-secret MONACA_CONSOLE_CLIENT_SECRET=dev-console-client-secret
./monaca-server migrate >/tmp/m.log 2>&1 && ./monaca-server bootstrap >/tmp/b.log 2>&1
setsid nohup ./monaca-server serve >/tmp/s.log 2>&1 < /dev/null &
SRV=$!
trap 'kill $SRV 2>/dev/null || true' EXIT
for i in $(seq 1 40); do curl -sf -m 2 http://127.0.0.1:18081/healthz >/dev/null 2>&1 && break; sleep 1; done
B=http://127.0.0.1:18081
cat > /tmp/mk.py <<'PY'
import json, sys
kind = sys.argv[1]
if kind == 'decide':
    print(json.dumps({'resource_type': 'note', 'action': 'delete', 'resource_id': 'note_01', 'attributes': []}))
elif kind == 'good':
    print(json.dumps({'resource_type': 'note', 'action': 'delete', 'policy': 'permit(principal, action, resource);'}))
elif kind == 'bad':
    print(json.dumps({'resource_type': 'note', 'action': 'delete', 'policy': 'permit(principal, action'}))
PY
python3 /tmp/mk.py decide > /tmp/d.json
python3 /tmp/mk.py good > /tmp/g.json
python3 /tmp/mk.py bad > /tmp/x.json
P=0; F=0
ok(){ P=$((P+1)); echo "PASS $1"; }
no(){ F=$((F+1)); echo "FAIL $1"; }
BASIC=$(printf "monaca-admin:%s" "$MONACA_BOOTSTRAP_ADMIN_CLIENT_SECRET" | base64 -w0)
AT=$(curl -s -X POST $B/t/demo/oauth2/token -H "authorization: Basic $BASIC" -H "content-type: application/x-www-form-urlencoded" --data-urlencode "grant_type=client_credentials" --data-urlencode "scope=monaca:admin" --data-urlencode "resource=$B/v1" | grep -o "eyJ[A-Za-z0-9._-]*" | head -1)
A="authorization: Bearer $AT"; J="content-type: application/json"
decide(){ curl -s -X POST "$B/v1/authorize/instance" -H "$A" -H "$J" --data @/tmp/d.json; }
echo "=== 1. absent policy ==="
curl -s -o /dev/null -X DELETE "$B/v1/instance-policies/note/delete" -H "$A"
R=$(decide); echo "  $R"
case "$R" in *no_policy*) ok "P: absent policy denies";; *) no "P: $R";; esac
echo "=== 2. allowing policy ==="
curl -s -o /dev/null -X PUT "$B/v1/instance-policies" -H "$A" -H "$J" --data @/tmp/g.json
R=$(decide); echo "  $R"
case "$R" in *'"decision":"allow"'*) ok "P: a matching policy allows";; *) no "P: $R";; esac
echo "=== 3. malformed policy ==="
curl -s -o /dev/null -X PUT "$B/v1/instance-policies" -H "$A" -H "$J" --data @/tmp/x.json
R=$(decide); echo "  $R"
case "$R" in *malformed*) ok "P: a malformed policy denies";; *) no "P: $R";; esac
echo "=== 4. removing it turns allow back into deny ==="
curl -s -o /dev/null -X PUT "$B/v1/instance-policies" -H "$A" -H "$J" --data @/tmp/g.json
R1=$(decide)
curl -s -o /dev/null -X DELETE "$B/v1/instance-policies/note/delete" -H "$A"
R2=$(decide)
echo "  before: $R1"
echo "  after:  $R2"
case "$R1$R2" in *'"allow"'*no_policy*) ok "P: removing a policy turns allow into deny";; *) no "P: $R1 / $R2";; esac
echo "=== 5. a credential without management access ==="
CBASIC=$(printf "monaca-console:%s" "$MONACA_CONSOLE_CLIENT_SECRET" | base64 -w0)
CT=$(curl -s -X POST $B/t/demo/oauth2/token -H "authorization: Basic $CBASIC" -H "content-type: application/x-www-form-urlencoded" --data-urlencode "grant_type=client_credentials" --data-urlencode "scope=openid" --data-urlencode "resource=$B/v1" | grep -o "eyJ[A-Za-z0-9._-]*" | head -1)
C=$(curl -s -o /tmp/body -w "%{http_code}" -X POST "$B/v1/authorize/instance" -H "authorization: Bearer $CT" -H "$J" --data @/tmp/d.json)
echo "  status=$C $(head -c 110 /tmp/body)"
case "$C" in 401|403) ok "P: no management access means no decision";; *) no "P: returned $C";; esac
echo "PASS=$P FAIL=$F"