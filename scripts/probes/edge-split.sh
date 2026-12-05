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
cat > /etc/nginx/conf.d/edge.conf <<'CONF'
server {
  listen 18080;
  location /bff/ { proxy_pass http://127.0.0.1:18082; proxy_connect_timeout 2s; }
  location /t/   { proxy_pass http://127.0.0.1:18081; }
}
CONF
nginx -t 2>&1 | tail -1
nginx
sleep 1
P=0; F=0
ok(){ P=$((P+1)); echo "PASS $1"; }
no(){ F=$((F+1)); echo "FAIL $1"; }
echo "=== the gateway is down, the server is up ==="
C=$(curl -s -o /tmp/body -w "%{http_code}" http://127.0.0.1:18080/bff/callback)
echo "  /bff/callback -> $C"
[ "$C" = "502" ] && ok "N: the BFF path is down" || no "P: expected 502, got $C"
C=$(curl -s -o /tmp/body -w "%{http_code}" "http://127.0.0.1:18080/t/demo/oauth2/authorize?client_id=monaca-console&redirect_uri=http%3A%2F%2F127.0.0.1%3A18081%2Fbff%2Fcallback&response_type=code&scope=openid&state=x&code_challenge=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&code_challenge_method=S256")
echo "  /t/demo/oauth2/authorize -> $C"
[ "$C" = "302" ] && ok "P: the tenant path still answers while the BFF is down" || no "P: expected 302, got $C"
echo "=== bring a gateway up and the BFF path recovers ==="
python3 -c "import http.server,socketserver;h=http.server.SimpleHTTPRequestHandler;socketserver.TCPServer((chr(49)+chr(50)+chr(55)+chr(46)+chr(48)+chr(46)+chr(48)+chr(46)+chr(49),18082),h).serve_forever()" >/dev/null 2>&1 &
GW=$!
sleep 2
C=$(curl -s -o /tmp/body -w "%{http_code}" http://127.0.0.1:18080/bff/callback)
echo "  /bff/callback -> $C"
[ "$C" != "502" ] && ok "P: the BFF path recovers when its upstream exists" || no "P: still 502"
kill $GW 2>/dev/null || true
echo "PASS=$P FAIL=$F"