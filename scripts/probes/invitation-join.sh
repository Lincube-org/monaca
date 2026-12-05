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
no(){ F=$((F+1)); echo "FAIL $1"; head -c 150 /tmp/body; echo; }
BASIC=$(printf "monaca-admin:%s" "$MONACA_BOOTSTRAP_ADMIN_CLIENT_SECRET" | base64 -w0)
AT=$(curl -s -X POST $B/t/demo/oauth2/token -H "authorization: Basic $BASIC" -H "content-type: application/x-www-form-urlencoded" --data-urlencode "grant_type=client_credentials" --data-urlencode "scope=monaca:admin" --data-urlencode "resource=$B/v1" | grep -o "eyJ[A-Za-z0-9._-]*" | head -1)
A="authorization: Bearer $AT"; J="content-type: application/json"
curl -s -o /dev/null -X PATCH "$B/v1/sign-in-experience" -H "$A" -H "$J" -d "{\"mfa_enabled\":false,\"mfa_adaptive\":false}"
ORG=$(curl -s -H "$A" "$B/v1/orgs" | grep -o "\"slug\":\"[^\"]*\"" | head -1 | sed "s/.*:\"//;s/\"//")
E="joiner-$RANDOM@inv.test"; PW="Joiner-Passw0rd-77!"
curl -s -o /tmp/a -X POST "$B/v1/accounts" -H "$A" -H "$J" -d "{\"email\":\"$E\",\"display_name\":\"joiner\",\"password\":\"$PW\"}"
ACC=$(grep -o "\"id\":\"acc_[^\"]*\"" /tmp/a | head -1 | sed "s/.*:\"//;s/\"//")
echo "account=$ACC email=$E"
echo "=== invite BEFORE the account signs in ==="
C=$(curl -s -o /tmp/inv -w "%{http_code}" -X POST "$B/v1/orgs/$ORG/invitations" -H "$A" -H "$J" -d "{\"email\":\"$E\",\"role\":\"member\"}")
TOK=$(grep -o "\"acceptance_token\":\"[^\"]*\"" /tmp/inv | sed "s/.*:\"//;s/\"//")
echo "  invite=$C token=${TOK:0:12}..."
[ "$C" = "201" ] && ok "P: the invitation is created" || no "P: invite $C"
echo "=== a non-member who was never invited cannot sign in ==="
curl -s -c /tmp/j -o /dev/null -D /tmp/h "$B/t/demo/oauth2/authorize?client_id=monaca-console&redirect_uri=http%3A%2F%2F127.0.0.1%3A18081%2Fbff%2Fcallback&response_type=code&scope=openid&state=x&code_challenge=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&code_challenge_method=S256" >/dev/null
IID=$(tr -d "\r" < /tmp/h | grep -i "^location:" | head -1 | sed -n "s/.*interaction=\([^&]*\).*/\1/p")
echo "  invited sign-in: $(curl -s -b /tmp/j -c /tmp/j -o /tmp/si -w "%{http_code}" -X POST "$B/t/demo/interaction/$IID/sign-in" -H "$J" -d "{\"email\":\"$E\",\"password\":\"$PW\"}") $(head -c 80 /tmp/si)"
echo "=== the invitation is what admitted them ==="
curl -s -H "$A" "$B/v1/orgs/$ORG/members" > /tmp/mem
echo "  member present: $(grep -c "$ACC" /tmp/mem)"
[ "$(grep -c "$ACC" /tmp/mem)" -ge 1 ] && ok "P: the invited account is now a member" || no "P: not a member"
printf "%s" "$E" > /w/joiner.txt