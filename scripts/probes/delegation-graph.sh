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
ORG=$(curl -s -H "$A" "$B/v1/orgs" | grep -o "\"slug\":\"[^\"]*\"" | head -1 | sed "s/.*:\"//;s/\"//")
ACC=$(curl -s -H "$A" "$B/v1/accounts" | grep -o "\"id\":\"acc_[^\"]*\"" | head -1 | sed "s/.*:\"//;s/\"//")
echo "  org=$ORG account=$ACC"
NAME="graph-$RANDOM"
C=$(curl -s -o /tmp/ag -w "%{http_code}" -X POST "$B/v1/orgs/$ORG/agents" -H "$A" -H "$J" -d "{\"name\":\"$NAME\",\"description\":\"probe\",\"owner_account_id\":\"$ACC\"}")
AG=$(grep -o "\"id\":\"[^\"]*\"" /tmp/ag | head -1 | sed "s/.*:\"//;s/\"//")
echo "  agent -> $C $AG"
[ "$C" = "201" ] && ok "P: an agent is created" || no "P: agent $C"
GC=$(curl -s -o /tmp/gr -w "%{http_code}" -X POST "$B/v1/orgs/$ORG/grants" -H "$A" -H "$J" -d "{\"agent_id\":\"$AG\",\"account_id\":\"$ACC\",\"resource\":\"https://api.example.com\",\"scopes\":[\"read\"]}")
GID=$(grep -o "\"id\":\"[^\"]*\"" /tmp/gr | head -1 | sed "s/.*:\"//;s/\"//")
echo "  grant -> $GC $GID"
[ "$GC" = "201" ] && ok "P: a grant is created" || no "P: grant $GC $(head -c 150 /tmp/gr)"
echo "=== the graph ==="
curl -s -o /tmp/g -H "$A" "$B/v1/orgs/$ORG/agents/delegation-graph"
NODE=$(python3 -c "import json;d=json.load(open('/tmp/g'));print(sum(1 for n in d['nodes'] if n['id']=='$AG'))")
EDGE=$(python3 -c "import json;d=json.load(open('/tmp/g'));print(sum(1 for e in d['edges'] if e['to']=='$AG'))")
ROOT=$(python3 -c "import json;d=json.load(open('/tmp/g'));print(sum(1 for e in d['edges'] if e['to']=='$AG' and e['from'] is None))")
echo "  nodes=$NODE edges=$EDGE root_edges=$ROOT"
[ "$NODE" = "1" ] && ok "P: the new agent is a node" || no "P: node missing"
[ "$EDGE" = "1" ] && ok "P: its grant is an edge" || no "P: edge missing"
[ "$ROOT" = "1" ] && ok "P: the grant is a root edge (from is null)" || no "P: from is not null"
echo "=== revoke the grant, the edge must go ==="
curl -s -o /dev/null -X DELETE "$B/v1/orgs/$ORG/grants/$GID" -H "$A"
curl -s -o /tmp/g2 -H "$A" "$B/v1/orgs/$ORG/agents/delegation-graph"
EDGE2=$(python3 -c "import json;d=json.load(open('/tmp/g2'));print(sum(1 for e in d['edges'] if e['to']=='$AG'))")
echo "  edges after revoke: $EDGE2"
[ "$EDGE2" = "0" ] && ok "P: a revoked grant is no longer an edge" || no "P: edge survived revocation"
echo "PASS=$P FAIL=$F"