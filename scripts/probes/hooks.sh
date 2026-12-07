#!/usr/bin/env bash
#
# A synchronous hook decides the flow: `pre-sign-in` can refuse a password that is correct.
#
#   bash scripts/probes/hooks.sh
#
# Three behaviours are load-bearing and all three are tested here, because the failure mode of each
# is silent:
#
#   * a hook that answers "deny" stops the sign-in — the password being right is not enough;
#   * a hook that is unreachable follows its fail_policy: `fail_closed` refuses, `fail_open` allows;
#   * an answer that names neither allow nor deny counts as a failure, never as permission.
set -uo pipefail

B="${MONACA_CONSOLE_URL:-https://logto.lincube.top}"
A="${MONACA_AUTH_UI_URL:-https://auth.lincube.top}"
HOOK_PORT="${HOOK_PORT:-9190}"
LISTENER="monaca-hook-decision"

pass=0
fail=0
ok() { pass=$((pass + 1)); echo "PASS $1"; }
no() { fail=$((fail + 1)); echo "FAIL $1"; }

cleanup() {
  [ -n "${HOOK:-}" ] && curl -s -o /dev/null -X DELETE "$B/v1/hooks/$HOOK" -H "authorization: Bearer $AT" 2>/dev/null || true
  docker rm -f "$LISTENER" >/dev/null 2>&1 || true
  rm -f /tmp/hook_mode /tmp/hook_listener.py
}
trap cleanup EXIT

cat > /tmp/hook_listener.py <<PYEOF
import http.server, socketserver
class H(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        self.rfile.read(int(self.headers.get('content-length', 0) or 0))
        try:
            mode = open('/tmp/hook_mode').read().strip()
        except OSError:
            mode = 'allow'
        body = '{"allow": true}' if mode == 'allow' else (
            '{"allow": false, "reason": "blocked by the probe"}' if mode == 'deny' else '{"verdict": "unclear"}')
        raw = body.encode()
        self.send_response(200)
        self.send_header('content-type', 'application/json')
        self.send_header('content-length', str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)
    def log_message(self, *a): pass
socketserver.TCPServer.allow_reuse_address = True
with socketserver.TCPServer(('127.0.0.1', $HOOK_PORT), H) as s:
    s.serve_forever()
PYEOF
echo allow > /tmp/hook_mode
docker rm -f "$LISTENER" >/dev/null 2>&1 || true
docker run -d --name "$LISTENER" --network container:monaca-dev-server-1 -v /tmp:/tmp \
  python:3.12-slim python /tmp/hook_listener.py >/dev/null 2>&1
sleep 2
docker ps --format '{{.Names}}' | grep -q "$LISTENER" && ok "a hook endpoint is listening" || no "listener did not start"

cd /opt/monaca
set -a
. ./.env
set +a
BASIC=$(printf 'monaca-admin:%s' "$MONACA_BOOTSTRAP_ADMIN_CLIENT_SECRET" | base64 -w0)
AT=$(curl -s -X POST "$B/t/demo/oauth2/token" -H "authorization: Basic $BASIC" \
  -H 'content-type: application/x-www-form-urlencoded' \
  --data-urlencode 'grant_type=client_credentials' --data-urlencode 'scope=monaca:admin' \
  --data-urlencode "resource=$MONACA_PUBLIC_BASE_URL/v1" | grep -o 'eyJ[A-Za-z0-9._-]*' | head -1)

C=$(curl -s -o /tmp/hook_created.json -w '%{http_code}' -X POST "$B/v1/hooks" \
  -H "authorization: Bearer $AT" -H 'content-type: application/json' \
  -d "{\"hook_point\":\"pre-sign-in\",\"url\":\"http://127.0.0.1:$HOOK_PORT/hook\",\"fail_policy\":\"fail_closed\",\"timeout_ms\":2000}")
HOOK=$(python3 -c 'import json;print(json.load(open("/tmp/hook_created.json")).get("id",""))' 2>/dev/null)
[ "$C" = "201" ] && [ -n "$HOOK" ] && ok "a pre-sign-in hook is installed" || no "create -> $C"

# Sign in through a fresh interaction at the given password.
try_sign_in() {
  local jar="/tmp/hook_jar_$1"
  rm -f "$jar"
  local loc iid
  loc=$(curl -s -b "$jar" -c "$jar" -o /dev/null -D - -m 15 \
    "$B/t/demo/oauth2/authorize?response_type=code&client_id=monaca-console&redirect_uri=$(python3 -c "import urllib.parse,sys;print(urllib.parse.quote(sys.argv[1],safe=''))" "$B/bff/callback")&scope=openid%20profile&state=s1&code_challenge=abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG&code_challenge_method=S256" |
    tr -d '\r' | sed -n 's/^[Ll]ocation: //p')
  iid=$(echo "$loc" | sed -n 's/.*interaction=\([^&]*\).*/\1/p')
  curl -s -o /tmp/hook_answer_$1.json -w '%{http_code}' -b "$jar" -c "$jar" \
    -X POST "$A/t/demo/interaction/$iid/sign-in" -H 'content-type: application/json' \
    -d '{"identifier":"demo@demo.localhost","password":"Testpass"}'
}

# 1. deny really denies a correct password.
#
# The hook's own reason is deliberately not echoed to the caller — it can describe internal policy,
# and the person signing in is not the person who wrote it. The refusal is generic and the reason
# lands in the audit trail instead.
echo deny > /tmp/hook_mode
C=$(try_sign_in deny)
[ "$C" = "403" ] && grep -q 'MONACA_HOOK_DENIED' /tmp/hook_answer_deny.json &&
  ok "a denying hook stops a correct password (403 MONACA_HOOK_DENIED)" ||
  no "deny -> $C: $(head -c 120 /tmp/hook_answer_deny.json)"

# 2. allow really allows.
echo allow > /tmp/hook_mode
C=$(try_sign_in allow)
grep -q 'redirect_to' /tmp/hook_answer_allow.json &&
  ok "an allowing hook lets the sign-in through" || no "allow -> $C: $(head -c 100 /tmp/hook_answer_allow.json)"

# 3. An answer that decides nothing is a failure, not a permission.
echo unclear > /tmp/hook_mode
C=$(try_sign_in unclear)
grep -q 'redirect_to' /tmp/hook_answer_unclear.json &&
  no "an answer with no decision was read as permission" ||
  ok "an answer that names no decision is treated as a failure"

# 4. Unreachable + fail_closed refuses.
docker stop "$LISTENER" >/dev/null 2>&1
C=$(try_sign_in closed)
grep -q 'redirect_to' /tmp/hook_answer_closed.json &&
  no "an unreachable fail_closed hook allowed the sign-in" ||
  ok "an unreachable hook under fail_closed refuses the sign-in"

# 5. The same outage under fail_open allows.
curl -s -o /dev/null -X PATCH "$B/v1/hooks/$HOOK" -H "authorization: Bearer $AT" \
  -H 'content-type: application/json' -d '{"fail_policy":"fail_open"}'
C=$(try_sign_in open)
grep -q 'redirect_to' /tmp/hook_answer_open.json &&
  ok "the same outage under fail_open allows the sign-in" || no "fail_open -> $C: $(head -c 100 /tmp/hook_answer_open.json)"

# 6. Removing the hook restores a plain password sign-in.
curl -s -o /dev/null -X DELETE "$B/v1/hooks/$HOOK" -H "authorization: Bearer $AT"
HOOK=""
C=$(try_sign_in plain)
grep -q 'redirect_to' /tmp/hook_answer_plain.json &&
  ok "with no hook the password sign-in works again" || no "no hook -> $C"

echo "PASS=$pass FAIL=$fail"
[ "$fail" -eq 0 ]
