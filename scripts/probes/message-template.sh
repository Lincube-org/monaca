#!/usr/bin/env bash
#
# A message-template override changes the mail, and removing it changes it back.
#
# A template editor that saves but never reaches the message is the worst kind: the operator
# believes the wording changed and every recipient keeps getting the old one.
#
#   bash scripts/probes/message-template.sh
#
# Note the two operations, which are easy to confuse (and were, when this was first tried):
#   DELETE /v1/message-templates/{purpose}/{locale}          removes an override
#   POST   /v1/message-templates/{purpose}/{locale}/restore  re-seeds a built-in row deleted with ?builtin=true
set -uo pipefail

B="${MONACA_CONSOLE_URL:-https://logto.lincube.top}"
SINK="${SINK_CONTAINER:-monaca-smtp-sink}"
ADDR="template-probe-$RANDOM@demo.localhost"
MARK="MT-PROBE-$RANDOM"

pass=0
fail=0
ok() { pass=$((pass + 1)); echo "PASS $1"; }
no() { fail=$((fail + 1)); echo "FAIL $1"; }

cleanup() {
  curl -s -o /dev/null -X DELETE "$B/v1/message-templates/invitation/zh-cn" -H "authorization: Bearer $AT" 2>/dev/null || true
  for I in $(curl -s -H "authorization: Bearer $AT" "$B/v1/orgs/acme/invitations" 2>/dev/null |
    python3 -c "import json,sys
for i in json.load(sys.stdin)['items']:
    if i['email'].startswith('template-probe'): print(i['id'])" 2>/dev/null); do
    curl -s -o /dev/null -X DELETE "$B/v1/orgs/acme/invitations/$I" -H "authorization: Bearer $AT" 2>/dev/null || true
  done
  rm -f /tmp/mt_*.json /tmp/mt_mail.eml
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

ORIGINAL=$(curl -s -H "authorization: Bearer $AT" "$B/v1/message-templates" |
  python3 -c "import json,sys
row = next(x for x in json.load(sys.stdin)['items'] if x['purpose']=='invitation' and x['locale']=='zh-cn')
print(row['subject'])" 2>/dev/null)
[ -n "$ORIGINAL" ] && ok "the built-in invitation copy is readable" || no "no template to override"

# 1. Override it.
C=$(curl -s -o /tmp/mt_patch.json -w '%{http_code}' -X PATCH "$B/v1/message-templates/invitation/zh-cn" \
  -H "authorization: Bearer $AT" -H 'content-type: application/json' \
  -d "{\"subject\":\"$MARK 加入 {{org}}\",\"body\":\"标记 $MARK，组织 {{org}}。\"}")
[ "$C" = "200" ] && ok "the override is saved" || no "patch -> $C"

# 2. The next message carries it.
BEFORE=$(docker exec "$SINK" sh -c 'ls /tmp/mailbox 2>/dev/null | wc -l' 2>/dev/null || echo 0)
curl -s -o /dev/null -X POST "$B/v1/orgs/acme/invitations" -H "authorization: Bearer $AT" \
  -H 'content-type: application/json' -d "{\"email\":\"$ADDR\",\"role\":\"member\",\"locale\":\"zh-CN\"}"
for _ in $(seq 1 20); do
  NOW=$(docker exec "$SINK" sh -c 'ls /tmp/mailbox 2>/dev/null | wc -l' 2>/dev/null || echo 0)
  [ "$NOW" -gt "$BEFORE" ] && break
  sleep 2
done
docker exec "$SINK" sh -c 'ls -t /tmp/mailbox/* | head -1 | xargs cat' > /tmp/mt_mail.eml 2>/dev/null
grep -q "$MARK" /tmp/mt_mail.eml && ok "the delivered message carries the override" || no "the mail did not carry the override"

# 3. Removing the override restores the built-in copy.
C=$(curl -s -o /dev/null -w '%{http_code}' -X DELETE "$B/v1/message-templates/invitation/zh-cn" -H "authorization: Bearer $AT")
[ "$C" = "204" ] && ok "the override is removed" || no "delete -> $C"
BACK=$(curl -s -H "authorization: Bearer $AT" "$B/v1/message-templates" |
  python3 -c "import json,sys
row = next(x for x in json.load(sys.stdin)['items'] if x['purpose']=='invitation' and x['locale']=='zh-cn')
print('customized=' + str(row['customized']) + ' ' + row['subject'])" 2>/dev/null)
echo "$BACK" | grep -q "customized=False" && ok "the built-in copy is back" || no "still customized: $BACK"

echo "PASS=$pass FAIL=$fail"
[ "$fail" -eq 0 ]
