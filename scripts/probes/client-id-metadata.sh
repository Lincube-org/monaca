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
s.bind(('127.0.0.1', 18099))
s.listen(8)
open('/tmp/seen', 'w').write('listening')
s.settimeout(30)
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
no(){ F=$((F+1)); echo "FAIL $1"; }
python3 /tmp/listen.py > /dev/null 2>&1 &
LSN=$!
for i in $(seq 1 20); do [ -f /tmp/seen ] && break; sleep 0.5; done
echo "  listener state: [$(cat /tmp/seen 2>/dev/null)]"
grep -q listening /tmp/seen 2>/dev/null && ok "P: the listener is up" || no "P: the listener never started"
echo "=== self-check: make a connection the listener must record ==="
python3 -c "import socket; s=socket.create_connection(('127.0.0.1',18099),2); s.close()" 2>/dev/null
sleep 1
BEFORE=$(grep -o CONNECTED /tmp/seen 2>/dev/null | wc -l)
echo "  connections recorded after the self-check: $BEFORE"
[ "$BEFORE" = "1" ] && ok "P: the listener records a connection (the check is not vacuous)" || no "P: the self-check was not recorded"
echo "=== now the authorize request against the same address ==="
URL=$(python3 -c "import urllib.parse;print(urllib.parse.quote('https://127.0.0.1:18099/metadata.json',safe=''))")
C=$(curl -s -o /tmp/r -w "%{http_code}" "$B/t/demo/oauth2/authorize?client_id=$URL&redirect_uri=http%3A%2F%2F127.0.0.1%3A18081%2Fbff%2Fcallback&response_type=code&scope=openid&state=x&code_challenge=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&code_challenge_method=S256")
echo "  authorize=$C :: $(head -c 110 /tmp/r)"
sleep 2
AFTER=$(grep -o CONNECTED /tmp/seen 2>/dev/null | wc -l)
echo "  connections recorded after the request: $AFTER"
[ "$AFTER" = "$BEFORE" ] && ok "P: the server never connected to the loopback address" || no "P: the server connected ($AFTER > $BEFORE)"
[ "$C" != "302" ] && ok "N: the loopback client id is refused" || no "N: it produced a redirect"
kill $LSN 2>/dev/null || true
echo "PASS=$P FAIL=$F"