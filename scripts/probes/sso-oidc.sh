#!/usr/bin/env bash
#
# An OIDC single-sign-on round trip: a stub provider, a real redirect, a session.
#
#   bash scripts/probes/sso-oidc.sh
#
# The connector's callback trusts the provider's `userinfo` answer (it is the documented design: the
# provider's word is the whole authentication), so the stub signs nothing — which makes this the one
# SSO path that can be exercised end to end without a private key.
#
# The stub runs on the host network so both the server (through the bridge address) and this script
# (through loopback) can reach the same endpoints; binding it to a container namespace only serves one
# of them, which was the first version's mistake.
set -uo pipefail

B="${MONACA_CONSOLE_URL:-https://logto.lincube.top}"
A="${MONACA_AUTH_UI_URL:-https://auth.lincube.top}"
STUB_PORT="${STUB_PORT:-9101}"
BRIDGE="${HOST_BRIDGE_IP:-172.17.0.1}"
CONNECTOR="sso-stub-$RANDOM"
DOMAIN="sso$RANDOM.local"
EMAIL="oidc-probe@$DOMAIN"

pass=0
fail=0
ok() { pass=$((pass + 1)); echo "PASS $1"; }
no() { fail=$((fail + 1)); echo "FAIL $1"; }

cleanup() {
  [ -n "${CONNECTOR:-}" ] && curl -s -o /dev/null -X DELETE "$B/v1/sso-connectors/$CONNECTOR" -H "authorization: Bearer $AT" 2>/dev/null || true
  [ -n "${ACCOUNT:-}" ] && curl -s -o /dev/null -X DELETE "$B/v1/accounts/$ACCOUNT?confirm=$EMAIL" -H "authorization: Bearer $AT" 2>/dev/null || true
  curl -s -o /dev/null -X PATCH "$B/v1/sign-in-experience" -H "authorization: Bearer $AT" \
    -H 'content-type: application/json' -d '{"single_sign_on_enabled":false}' 2>/dev/null || true
  docker rm -f monaca-sso-stub >/dev/null 2>&1 || true
  rm -f /tmp/sso_stub.py /tmp/sso_jar
}
trap cleanup EXIT

cat > /tmp/sso_stub.py <<PYEOF
import json, urllib.parse, http.server, socketserver
EMAIL = "$EMAIL"
class H(http.server.BaseHTTPRequestHandler):
    def _json(self, obj, code=200):
        body = json.dumps(obj).encode()
        self.send_response(code); self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(body))); self.end_headers(); self.wfile.write(body)
    def do_GET(self):
        u = urllib.parse.urlparse(self.path); q = urllib.parse.parse_qs(u.query)
        if u.path == "/authorize":
            target = q.get("redirect_uri", [""])[0] + "?" + urllib.parse.urlencode(
                {"code": "stub-code", "state": q.get("state", [""])[0]})
            self.send_response(302); self.send_header("location", target); self.end_headers(); return
        if u.path == "/userinfo":
            self._json({"sub": "stub-subject", "email": EMAIL, "email_verified": True, "name": "Stub Person"}); return
        self._json({"error": "unknown"}, 404)
    def do_POST(self):
        self.rfile.read(int(self.headers.get("content-length", 0) or 0))
        if urllib.parse.urlparse(self.path).path == "/token":
            self._json({"access_token": "stub", "token_type": "Bearer", "expires_in": 3600, "id_token": "stub.id"}); return
        self._json({"error": "unknown"}, 404)
    def log_message(self, *a): pass
socketserver.TCPServer.allow_reuse_address = True
with socketserver.TCPServer(("0.0.0.0", $STUB_PORT), H) as s:
    s.serve_forever()
PYEOF
docker rm -f monaca-sso-stub >/dev/null 2>&1 || true
docker run -d --name monaca-sso-stub --network host -v /tmp:/tmp python:3.12-slim \
  python /tmp/sso_stub.py >/dev/null 2>&1
sleep 2
curl -s -o /dev/null -w '' "http://$BRIDGE:$STUB_PORT/userinfo"
[ "$(curl -s -o /dev/null -w '%{http_code}' "http://$BRIDGE:$STUB_PORT/userinfo")" = "200" ] &&
  ok "the stub provider answers on the bridge address" || no "the stub is not reachable"

cd /opt/monaca
set -a
. ./.env
set +a
BASIC=$(printf 'monaca-admin:%s' "$MONACA_BOOTSTRAP_ADMIN_CLIENT_SECRET" | base64 -w0)
AT=$(curl -s -X POST "$B/t/demo/oauth2/token" -H "authorization: Basic $BASIC" \
  -H 'content-type: application/x-www-form-urlencoded' \
  --data-urlencode 'grant_type=client_credentials' --data-urlencode 'scope=monaca:admin' \
  --data-urlencode "resource=$MONACA_PUBLIC_BASE_URL/v1" | grep -o 'eyJ[A-Za-z0-9._-]*' | head -1)

# Single sign-on has to be switched on for the tenant, and off again by the trap.
C=$(curl -s -o /dev/null -w '%{http_code}' -X PATCH "$B/v1/sign-in-experience" -H "authorization: Bearer $AT" \
  -H 'content-type: application/json' -d '{"single_sign_on_enabled":true}')
[ "$C" = "200" ] && ok "single sign-on is enabled for the tenant" || no "enable sso -> $C"

python3 - <<PYEOF
import json
json.dump({"connector_id": "$CONNECTOR", "display_name": "Stub OIDC",
           "issuer": "http://$BRIDGE:$STUB_PORT",
           "authorize_url": "http://$BRIDGE:$STUB_PORT/authorize",
           "token_url": "http://$BRIDGE:$STUB_PORT/token",
           "userinfo_url": "http://$BRIDGE:$STUB_PORT/userinfo",
           "client_id": "stub-client", "client_secret": "stub-secret",
           "email_domains": ["$DOMAIN"]}, open("/tmp/sso_conn.json", "w"))
PYEOF
C=$(curl -s -o /tmp/sso_created.json -w '%{http_code}' -X POST "$B/v1/sso-connectors" \
  -H "authorization: Bearer $AT" -H 'content-type: application/json' --data-binary @/tmp/sso_conn.json)
[ "$C" = "201" ] && ok "the OIDC connector is registered" || no "connector -> $C"

# The flow: interaction → provider → callback → a code for the original client.
JAR=/tmp/sso_jar
rm -f "$JAR"
AUTHZ="$B/t/demo/oauth2/authorize?response_type=code&client_id=monaca-console&redirect_uri=$(python3 -c "import urllib.parse,sys;print(urllib.parse.quote(sys.argv[1],safe=''))" "$B/bff/callback")&scope=openid%20profile&state=s1&code_challenge=abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG&code_challenge_method=S256"
LOC=$(curl -s -b "$JAR" -c "$JAR" -o /dev/null -D - -m 15 "$AUTHZ" | tr -d '\r' | sed -n 's/^[Ll]ocation: //p')
IID=$(echo "$LOC" | sed -n 's/.*interaction=\([^&]*\).*/\1/p')
[ -n "$IID" ] && ok "an interaction is created" || no "no interaction"
SSO=$(curl -s -b "$JAR" -c "$JAR" -o /dev/null -D - -m 15 \
  "$A/t/demo/sso/$CONNECTOR/authorize?interaction=$IID" | tr -d '\r' | sed -n 's/^[Ll]ocation: //p')
echo "$SSO" | grep -q "\$$BRIDGE\|$BRIDGE" && ok "the SP redirects to the provider" || no "redirect: $SSO"
CB=$(curl -s -o /dev/null -D - -m 15 "$SSO" | tr -d '\r' | sed -n 's/^[Ll]ocation: //p')
echo "$CB" | grep -q "/sso/$CONNECTOR/callback?code=" && ok "the provider returns a code to the callback" || no "callback url: $CB"
FINAL=$(curl -s -b "$JAR" -c "$JAR" -o /dev/null -D - -m 20 "$CB" | tr -d '\r' | sed -n 's/^[Ll]ocation: //p')
echo "$FINAL" | grep -q "bff/callback?code=" && ok "the sign-in completes with an authorization code" || no "final: $FINAL"

# The account was provisioned from the provider's answer.
sleep 1
ACCOUNT=$(curl -s -H "authorization: Bearer $AT" "$B/v1/accounts?query=oidc-probe@" |
  python3 -c "import json,sys
print(next((r['id'] for r in json.load(sys.stdin)['items'] if r['email'] == '$EMAIL'), ''))" 2>/dev/null)
[ -n "$ACCOUNT" ] && ok "the account was provisioned just in time" || no "no account for $EMAIL"

echo "PASS=$pass FAIL=$fail"
[ "$fail" -eq 0 ]
