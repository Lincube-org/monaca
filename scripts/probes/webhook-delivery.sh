#!/usr/bin/env bash
#
# A webhook has to arrive, carry a valid signature, and be recorded as delivered.
#
# "Created" is not "delivers": a webhook is an outbound call to somebody else's server, and every
# failure mode of it is silent on our side. This starts a listener inside the server's network
# namespace, subscribes it, makes an event happen, and checks all three.
#
#   bash scripts/probes/webhook-delivery.sh
set -uo pipefail

B="${MONACA_CONSOLE_URL:-https://logto.lincube.top}"
PORT="${HOOK_PORT:-9099}"
LISTENER="monaca-hook-probe"
ADDR="webhook-probe-$RANDOM@demo.localhost"

pass=0
fail=0
ok() { pass=$((pass + 1)); echo "PASS $1"; }
no() { fail=$((fail + 1)); echo "FAIL $1"; }

cleanup() {
  [ -n "${WEBHOOK:-}" ] && curl -s -o /dev/null -X DELETE "$B/v1/webhooks/$WEBHOOK" -H "authorization: Bearer $AT" 2>/dev/null || true
  [ -n "${ACCOUNT:-}" ] && curl -s -o /dev/null -X DELETE "$B/v1/accounts/$ACCOUNT?confirm=$ADDR" -H "authorization: Bearer $AT" 2>/dev/null || true
  docker rm -f "$LISTENER" >/dev/null 2>&1 || true
  rm -f /tmp/hook_probe.log /tmp/hook_listener_probe.py
}
trap cleanup EXIT

cd /opt/monaca
set -a
. ./.env
set +a
BASIC=$(printf 'monaca-admin:%s' "$MONACA_BOOTSTRAP_ADMIN_CLIENT_SECRET" | base64 -w0)
AT=$(curl -s -X POST "$B/t/demo/oauth2/token" -H "authorization: Basic $BASIC" \
  -H 'content-type: application/x-www-form-urlencoded' \
  --data-urlencode 'grant_type=client_credentials' --data-urlencode 'scope=monaca:admin' \
  --data-urlencode "resource=$MONACA_PUBLIC_BASE_URL/v1" | grep -o 'eyJ[A-Za-z0-9._-]*' | head -1)

cat > /tmp/hook_listener_probe.py <<'PY'
import http.server, socketserver, json
class H(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        n = int(self.headers.get('content-length', 0) or 0)
        body = self.rfile.read(n).decode('utf-8', 'replace')
        with open('/tmp/hook_probe.log', 'a') as f:
            f.write(json.dumps({"sig": self.headers.get('x-monaca-signature',''), "event": self.headers.get('x-monaca-event',''), "body": body}) + "\n")
        self.send_response(200); self.end_headers(); self.wfile.write(b'ok')
    def log_message(self, *a): pass
socketserver.TCPServer.allow_reuse_address = True
with socketserver.TCPServer(('127.0.0.1', PORT_PLACEHOLDER), H) as s:
    s.serve_forever()
PY
sed -i "s/PORT_PLACEHOLDER/$PORT/" /tmp/hook_listener_probe.py

rm -f /tmp/hook_probe.log
docker rm -f "$LISTENER" >/dev/null 2>&1 || true
docker run -d --name "$LISTENER" --network container:monaca-dev-server-1 -v /tmp:/tmp \
  python:3.12-slim python /tmp/hook_listener_probe.py >/dev/null 2>&1
sleep 2
docker ps --format '{{.Names}}' | grep -q "$LISTENER" && ok "the listener is running in the server's namespace" || no "listener did not start"

# 1. Subscribe it to one event.
CREATED=$(curl -s -o /tmp/hook_create.json -w '%{http_code}' -X POST "$B/v1/webhooks" \
  -H "authorization: Bearer $AT" -H 'content-type: application/json' \
  -d "{\"url\":\"http://127.0.0.1:$PORT/hook\",\"events\":[\"account.created\"]}")
[ "$CREATED" = "201" ] && ok "a webhook is subscribed" || no "webhook create -> $CREATED"
WEBHOOK=$(python3 -c 'import json;print(json.load(open("/tmp/hook_create.json"))["id"])' 2>/dev/null)
SECRET=$(python3 -c 'import json;print(json.load(open("/tmp/hook_create.json"))["secret"])' 2>/dev/null)

# 2. Make the event happen.
ACCOUNT_JSON=$(curl -s -X POST "$B/v1/accounts" -H "authorization: Bearer $AT" -H 'content-type: application/json' \
  -d "{\"email\":\"$ADDR\",\"display_name\":\"Webhook Probe\",\"password\":\"Webhook-pass-1\"}")
ACCOUNT=$(echo "$ACCOUNT_JSON" | python3 -c 'import json,sys;print(json.load(sys.stdin).get("id",""))' 2>/dev/null)
[ -n "$ACCOUNT" ] && ok "an event was produced (account created)" || no "account create failed"

# 3. It arrives, within a few seconds.
for _ in $(seq 1 20); do [ -s /tmp/hook_probe.log ] && break; sleep 1; done
if [ -s /tmp/hook_probe.log ]; then
  ok "the webhook arrived"
  # 4. The signature is an HMAC over the exact body with the webhook's own secret.
  VERDICT=$(python3 - "$SECRET" <<'PY'
import hmac, hashlib, json, sys
secret = sys.argv[1]
row = json.loads(open('/tmp/hook_probe.log').readline())
body = row['body']
computed = 'sha256=' + hmac.new(secret.encode(), body.encode('utf-8'), hashlib.sha256).hexdigest()
print('ok' if computed == row['sig'] else 'bad:' + row['sig'][:20])
PY
)
  [ "$VERDICT" = "ok" ] && ok "the signature verifies against the webhook's secret" || no "signature $VERDICT"
  grep -q '"event": "account.created"' /tmp/hook_probe.log 2>/dev/null || grep -q 'account.created' /tmp/hook_probe.log && ok "it carries the event name" || no "no event name"
else
  no "the webhook never arrived"
fi

# 5. The delivery is recorded, not just attempted.
sleep 1
DELIVERED=$(curl -s -H "authorization: Bearer $AT" "$B/v1/webhooks/$WEBHOOK/deliveries" | \
  python3 -c 'import json,sys; d=json.load(sys.stdin)["items"]; print(d[0]["status"] if d else "none")' 2>/dev/null)
[ "$DELIVERED" = "delivered" ] && ok "the delivery is recorded as delivered" || no "delivery status: $DELIVERED"

echo "PASS=$pass FAIL=$fail"
[ "$fail" -eq 0 ]
