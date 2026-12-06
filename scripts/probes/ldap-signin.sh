#!/usr/bin/env bash
#
# An LDAP sign-in, and the three things that must stay true around it.
#
#   bash scripts/probes/ldap-signin.sh
#
# Requires `slapd`, `ldapadd` and `docker` (for the loopback proxy); exits 3 (SKIP) without them, so
# it is not in the deploy sweep. Setup that took a few rounds to find:
#
#   * `ldap://` is only allowed to a **loopback** host (ADR-0008 §6), so the directory has to be
#     reachable at 127.0.0.1 *from the server's namespace*. A socat container sharing that namespace,
#     forwarding 127.0.0.1:1389 to the host's slapd, satisfies the rule without weakening it.
#   * the filter template's placeholder is `{email}` and receives the **whole address**, so
#     `(uid={email})` matches nothing; `(mail={email})` is what a directory of people looks like.
set -uo pipefail

B="${MONACA_CONSOLE_URL:-https://logto.lincube.top}"
A="${MONACA_AUTH_UI_URL:-https://auth.lincube.top}"
WORK=/tmp/ldap-probe
PORT="${LDAP_PORT:-1389}"
CONNECTOR="ldap-probe-$RANDOM"
DOMAIN="ldap$RANDOM.local"
EMAIL="alice@$DOMAIN"
PASSWORD="Alice-pass-1"

pass=0
fail=0
ok() { pass=$((pass + 1)); echo "PASS $1"; }
no() { fail=$((fail + 1)); echo "FAIL $1"; }

for tool in slapd ldapadd docker; do
  command -v "$tool" >/dev/null || { echo "SKIP: $tool is not installed"; exit 3; }
done

cleanup() {
  [ -n "${CONNECTOR:-}" ] && curl -s -o /dev/null -X DELETE "$B/v1/ldap-connectors/$CONNECTOR" -H "authorization: Bearer $AT" 2>/dev/null || true
  [ -n "${ACCOUNT:-}" ] && curl -s -o /dev/null -X DELETE "$B/v1/accounts/$ACCOUNT?confirm=$EMAIL" -H "authorization: Bearer $AT" 2>/dev/null || true
  docker rm -f monaca-ldap-proxy >/dev/null 2>&1 || true
  [ -n "${SLAPD_PID:-}" ] && kill "$SLAPD_PID" 2>/dev/null || true
  pkill -f "slapd -f $WORK" 2>/dev/null || true
  rm -rf "$WORK"
}
trap cleanup EXIT

mkdir -p "$WORK/db"
cat > "$WORK/slapd.conf" <<CONF
include /etc/ldap/schema/core.schema
include /etc/ldap/schema/cosine.schema
include /etc/ldap/schema/inetorgperson.schema
pidfile $WORK/slapd.pid
modulepath /usr/lib/ldap
moduleload back_mdb
database mdb
maxsize 10485760
suffix "dc=${DOMAIN%%.*},dc=local"
rootdn "cn=admin,dc=${DOMAIN%%.*},dc=local"
rootpw secret
directory $WORK/db
index objectClass eq
CONF
SUFFIX="dc=${DOMAIN%%.*},dc=local"
cat > "$WORK/seed.ldif" <<LDIF
dn: $SUFFIX
objectClass: dcObject
objectClass: organization
o: Probe
dc: ${DOMAIN%%.*}

dn: ou=people,$SUFFIX
objectClass: organizationalUnit
ou: people

dn: uid=alice,ou=people,$SUFFIX
objectClass: inetOrgPerson
uid: alice
cn: Alice Probe
sn: Probe
mail: $EMAIL
userPassword: $PASSWORD
LDIF

slapd -f "$WORK/slapd.conf" -h "ldap://0.0.0.0:$PORT/" -u root >/dev/null 2>&1 &
SLAPD_PID=$!
for _ in $(seq 1 15); do ldapsearch -x -H "ldap://127.0.0.1:$PORT" -s base -b "" namingContexts >/dev/null 2>&1 && break; sleep 1; done
ldapadd -x -H "ldap://127.0.0.1:$PORT" -D "cn=admin,$SUFFIX" -w secret -f "$WORK/seed.ldif" >/dev/null 2>&1 &&
  ok "a directory with one person is running" || no "the directory could not be seeded"

# The loopback proxy the rule requires.
HOST_IP=$(ip -4 addr show docker0 2>/dev/null | grep -o 'inet [0-9.]*' | awk '{print $2}')
docker rm -f monaca-ldap-proxy >/dev/null 2>&1 || true
docker run -d --name monaca-ldap-proxy --network container:monaca-dev-server-1 \
  alpine/socat "tcp-listen:$PORT,fork,reuseaddr" "tcp-connect:$HOST_IP:$PORT" >/dev/null 2>&1
sleep 2
docker ps --format '{{.Names}}' | grep -q monaca-ldap-proxy &&
  ok "a proxy makes the directory reachable at the server's loopback" || no "the proxy did not start"

cd /opt/monaca
set -a
. ./.env
set +a
BASIC=$(printf 'monaca-admin:%s' "$MONACA_BOOTSTRAP_ADMIN_CLIENT_SECRET" | base64 -w0)
AT=$(curl -s -X POST "$B/t/demo/oauth2/token" -H "authorization: Basic $BASIC" \
  -H 'content-type: application/x-www-form-urlencoded' \
  --data-urlencode 'grant_type=client_credentials' --data-urlencode 'scope=monaca:admin' \
  --data-urlencode "resource=$MONACA_PUBLIC_BASE_URL/v1" | grep -o 'eyJ[A-Za-z0-9._-]*' | head -1)

python3 - "$CONNECTOR" "$PORT" "$SUFFIX" "$DOMAIN" <<'PY' > "$WORK/conn.json"
import json, sys
connector, port, suffix, domain = sys.argv[1:5]
json.dump({"connector_id": connector, "display_name": "Probe LDAP",
           "url": f"ldap://127.0.0.1:{port}",
           "bind_dn": f"cn=admin,{suffix}", "bind_password": "secret",
           "base_dn": f"ou=people,{suffix}", "email_attribute": "mail",
           "user_filter": "(mail={email})", "domain": domain, "enabled": True}, sys.stdout)
PY
C=$(curl -s -o /dev/null -w '%{http_code}' -X POST "$B/v1/ldap-connectors" \
  -H "authorization: Bearer $AT" -H 'content-type: application/json' --data-binary @"$WORK/conn.json")
[ "$C" = "201" ] && ok "the LDAP connector is registered" || no "connector -> $C"

sign_in() {
  local jar="$WORK/jar-$1"
  rm -f "$jar"
  local loc
  loc=$(curl -s -b "$jar" -c "$jar" -o /dev/null -D - -m 15 \
    "$B/t/demo/oauth2/authorize?response_type=code&client_id=monaca-console&redirect_uri=$(python3 -c "import urllib.parse,sys;print(urllib.parse.quote(sys.argv[1],safe=''))" "$B/bff/callback")&scope=openid%20profile&state=s1&code_challenge=abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG&code_challenge_method=S256" |
    tr -d '\r' | sed -n 's/^[Ll]ocation: //p')
  local iid
  iid=$(echo "$loc" | sed -n 's/.*interaction=\([^&]*\).*/\1/p')
  curl -s -o "$WORK/answer-$1.json" -w '%{http_code}' -b "$jar" -c "$jar" \
    -X POST "$A/t/demo/interaction/$iid/sign-in" -H 'content-type: application/json' \
    -d "{\"identifier\":\"$2\",\"password\":\"$3\"}"
}

# 1. The bound password signs in.
CODE=$(sign_in good "$EMAIL" "$PASSWORD")
[ "$CODE" = "200" ] || [ "$CODE" = "403" ] && ok "the directory password authenticates" || no "sign-in -> $CODE"
ACCOUNT=$(curl -s -H "authorization: Bearer $AT" "$B/v1/accounts?query=${EMAIL%%@*}" |
  python3 -c "import json,sys
print(next((r['id'] for r in json.load(sys.stdin)['items'] if r['email'] == '$EMAIL'), ''))" 2>/dev/null)
[ -n "$ACCOUNT" ] && ok "the account was provisioned from the directory" || no "no account for $EMAIL"

# 2. A wrong password is refused.
CODE=$(sign_in bad "$EMAIL" "definitely-wrong")
[ "$CODE" = "401" ] && ok "a wrong directory password is refused (401)" || no "wrong password -> $CODE"

# 3. A dead directory fails closed — no local-password fallback.
docker stop monaca-ldap-proxy >/dev/null 2>&1
CODE=$(sign_in down "$EMAIL" "$PASSWORD")
[ "$CODE" = "401" ] && ok "a directory that is down refuses the sign-in (no fallback)" || no "directory down -> $CODE"
docker start monaca-ldap-proxy >/dev/null 2>&1

# 4. An address outside the connector's domain still uses the local password.
CODE=$(sign_in local "demo@demo.localhost" "Testpass")
[ "$CODE" = "200" ] || [ "$CODE" = "403" ] && ok "an address outside the domain is unaffected" || no "local account -> $CODE"

echo "PASS=$pass FAIL=$fail"
[ "$fail" -eq 0 ]
