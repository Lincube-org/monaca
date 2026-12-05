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
P=0; F=0
ok(){ P=$((P+1)); echo "PASS $1"; }
no(){ F=$((F+1)); echo "FAIL $1"; head -c 160 /tmp/body 2>/dev/null; echo; }
BASIC=$(printf "monaca-admin:%s" "$MONACA_BOOTSTRAP_ADMIN_CLIENT_SECRET" | base64 -w0)
AT=$(curl -s -X POST $B/t/demo/oauth2/token -H "authorization: Basic $BASIC" -H "content-type: application/x-www-form-urlencoded" --data-urlencode "grant_type=client_credentials" --data-urlencode "scope=monaca:admin" --data-urlencode "resource=$B/v1" | grep -o "eyJ[A-Za-z0-9._-]*" | head -1)
A="authorization: Bearer $AT"; J="content-type: application/json"
echo "=== generate a client certificate and pin its SHA-256 ==="
openssl req -x509 -newkey rsa:2048 -nodes -keyout /tmp/c.key -out /tmp/c.crt -days 30 -subj '/CN=mtls-client' 2>/dev/null
PIN=$(openssl x509 -in /tmp/c.crt -outform DER | sha256sum | cut -d' ' -f1)
printf '  pinned fingerprint: %s\n' "$PIN"
CID="mtls-$RANDOM"
C=$(curl -s -o /tmp/cl -w "%{http_code}" -X POST "$B/v1/clients" -H "$A" -H "$J" -d "{\"client_id\":\"$CID\",\"name\":\"mtls\",\"kind\":\"public\",\"token_auth_method\":\"tls_client_auth\",\"tls_client_cert_sha256\":\"$PIN\",\"redirect_uris\":[\"http://127.0.0.1:18081/cb\"],\"scopes\":[\"openid\"]}")
echo "  client create: $C $(head -c 120 /tmp/cl)"
tok(){ curl -s -o /tmp/tok -w "%{http_code}" -X POST $B/t/demo/oauth2/token -H "content-type: application/x-www-form-urlencoded" ${1:+-H "x-client-cert-sha256: $1"} --data-urlencode "grant_type=client_credentials" --data-urlencode "client_id=$CID" --data-urlencode "scope=openid"; }
echo "=== the presented certificate matches the pin ==="
C=$(tok "$PIN"); echo "  status=$C $(head -c 120 /tmp/tok)"
[ "$C" = "200" ] && ok "P: a matching certificate authenticates the client" || no "P: expected 200, got $C"
CNF=$(python3 -c "import json,base64,sys; t=json.load(open('/tmp/tok'))['access_token']; p=t.split('.')[1]; p+='='*(-len(p)%4); c=json.loads(base64.urlsafe_b64decode(p)); print(c.get('cnf',{}).get('x5t#S256',''))" 2>/dev/null)
echo "  cnf.x5t#S256=$CNF"
[ "$CNF" = "$PIN" ] && ok "P: the token is bound to that certificate" || no "P: cnf was $CNF"
echo "=== a different certificate is a different client ==="
OTHER=$(openssl req -x509 -newkey rsa:2048 -nodes -keyout /tmp/o.key -out /tmp/o.crt -days 30 -subj "/CN=other" 2>/dev/null; openssl x509 -in /tmp/o.crt -outform DER | sha256sum | cut -d" " -f1)
C=$(tok "$OTHER"); echo "  status=$C $(head -c 140 /tmp/tok)"
[ "$C" = "401" ] && ok "N: another certificate is refused (invalid_client)" || no "P: expected 401, got $C"
echo "=== no certificate at all ==="
C=$(tok ""); echo "  status=$C $(head -c 140 /tmp/tok)"
[ "$C" = "401" ] && ok "N: a client with no certificate is refused (invalid_client)" || no "P: expected 401, got $C"
echo "PASS=$P FAIL=$F"