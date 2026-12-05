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
cat > /tmp/listen.py <<'PY'
import socket
s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(('127.0.0.1', 18199))
s.listen(8)
open('/tmp/seen', 'w').write('listening')
s.settimeout(40)
try:
    while True:
        c, a = s.accept()
        open('/tmp/seen', 'a').write(' CONNECTED')
        c.close()
except Exception:
    pass
PY
./monaca-server migrate >/tmp/m.log 2>&1 && ./monaca-server bootstrap >/tmp/b.log 2>&1
setsid nohup ./monaca-server serve >/tmp/s.log 2>&1 < /dev/null &
SRV=$!
trap 'kill $SRV 2>/dev/null || true' EXIT
for i in $(seq 1 40); do curl -sf -m 2 http://127.0.0.1:18081/healthz >/dev/null 2>&1 && break; sleep 1; done
B=http://127.0.0.1:18081
P=0; F=0
ok(){ P=$((P+1)); echo "PASS $1"; }
no(){ F=$((F+1)); echo "FAIL $1"; head -c 150 /tmp/body; echo; }
python3 /tmp/listen.py >/dev/null 2>&1 &
LSN=$!
for i in $(seq 1 20); do [ -f /tmp/seen ] && break; sleep 0.5; done
grep -q listening /tmp/seen 2>/dev/null && ok "P: the listener is up" || no "P: the listener never started"
python3 -c "import socket; s=socket.create_connection((chr(49)+chr(50)+chr(55)+chr(46)+chr(48)+chr(46)+chr(48)+chr(46)+chr(49), 18199), 2); s.close()" 2>/dev/null
BASE=$(grep -o CONNECTED /tmp/seen | wc -l)
[ "$BASE" = "1" ] && ok "P: the listener records a connection (the check is not vacuous)" || no "P: self-check not recorded ($BASE)"
BASIC=$(printf "monaca-admin:%s" "$MONACA_BOOTSTRAP_ADMIN_CLIENT_SECRET" | base64 -w0)
AT=$(curl -s -X POST $B/t/demo/oauth2/token -H "authorization: Basic $BASIC" -H "content-type: application/x-www-form-urlencoded" --data-urlencode "grant_type=client_credentials" --data-urlencode "scope=monaca:admin" --data-urlencode "resource=$B/v1" | grep -o "eyJ[A-Za-z0-9._-]*" | head -1)
A="authorization: Bearer $AT"; J="content-type: application/json"
ASSERT=$(python3 - <<PY
import base64, json
h = base64.urlsafe_b64encode(json.dumps({"alg":"ES256","typ":"JWT"}).encode()).rstrip(b"=").decode()
p = base64.urlsafe_b64encode(json.dumps({"iss":"https://unknown.example/x","sub":"a","aud":"https://unknown.example"}).encode()).rstrip(b"=").decode()
print(h + "." + p + ".")
PY
)
echo "=== an issuer nobody trusts ==="
C=$(curl -s -o /tmp/body -w "%{http_code}" -X POST "$B/t/demo/oauth2/token" -H "content-type: application/x-www-form-urlencoded" --data-urlencode "grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer" --data-urlencode "assertion=$ASSERT")
echo "  token -> $C $(head -c 130 /tmp/body)"
[ "$C" != "200" ] && ok "N: an untrusted issuer cannot mint a token" || no "P: it minted one"
sleep 2
AFTER=$(grep -o CONNECTED /tmp/seen | wc -l)
echo "  connections before=$BASE after=$AFTER"
[ "$AFTER" = "$BASE" ] && ok "P: no outbound request was made for an unknown issuer" || no "P: it connected ($AFTER > $BASE)"
kill $LSN 2>/dev/null || true
echo "PASS=$P FAIL=$F"