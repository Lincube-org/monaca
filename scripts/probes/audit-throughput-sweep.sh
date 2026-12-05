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
BASIC=$(printf "monaca-admin:%s" "$MONACA_BOOTSTRAP_ADMIN_CLIENT_SECRET" | base64 -w0)
AT=$(curl -s -X POST $B/t/demo/oauth2/token -H "authorization: Basic $BASIC" -H "content-type: application/x-www-form-urlencoded" --data-urlencode "grant_type=client_credentials" --data-urlencode "scope=monaca:admin" --data-urlencode "resource=$B/v1" | grep -o "eyJ[A-Za-z0-9._-]*" | head -1)
A="authorization: Bearer $AT"; J="content-type: application/json"
curl -s -o /tmp/c -X POST "$B/v1/clients" -H "$A" -H "$J" -d "{\"client_id\":\"ctl-$RANDOM\",\"name\":\"ctl\",\"kind\":\"public\",\"redirect_uris\":[\"http://127.0.0.1:18081/cb\"],\"scopes\":[\"openid\"]}" >/dev/null
CID=$(grep -o "\"id\":\"cli_[^\"]*\"" /tmp/c | head -1 | sed "s/.*:\"//;s/\"//")
mode_of(){ case $1 in read) echo "GET /v1/clients/$CID";; write) echo "PATCH /v1/clients/$CID";; esac; }
run(){ # $1=W $2=mode
  rm -f /tmp/w*.txt
  START=$(date +%s%N); WPIDS=""
  for w in $(seq 1 $1); do
    ( for i in $(seq 1 $2); do
        if [ "$3" = "read" ]; then curl -s -o /dev/null -w "%{http_code}\n" -H "$A" "$B/v1/clients/$CID";
        else curl -s -o /dev/null -w "%{http_code}\n" -X PATCH "$B/v1/clients/$CID" -H "$A" -H "$J" -d "{\"name\":\"c-$w-$i-$RANDOM\"}"; fi
      done ) > /tmp/w$w.txt &
    WPIDS="$WPIDS $!"
  done
  wait $WPIDS
  END=$(date +%s%N); MS=$(( (END-START)/1000000 ))
  OK=$(cat /tmp/w*.txt 2>/dev/null | grep -c "^200$")
  RATE=$(awk -v ok=$OK -v ms=$MS "BEGIN{printf \"%.1f\", ok/(ms/1000)}")
  NON=$(cat /tmp/w*.txt 2>/dev/null | grep -vc "^200$")
  echo "  W=$1 $3 ok=$OK non200=$NON ms=$MS rate=$RATE/s"
}
echo "=== control: reads, no audit write ==="
for W in 1 2 4 8 16; do run $W 20 read; done