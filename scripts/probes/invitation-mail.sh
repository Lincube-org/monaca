#!/usr/bin/env bash
#
# The invitation actually reaches the invited address.
#
# The console used to claim no email was sent; the server queues a localized one. Both statements
# cannot be true, so this probe asks the only question that settles it: does a message arrive?
#
#   bash scripts/probes/invitation-mail.sh
#
# Needs the demo deployment's mail capture sink (see docs/handoff.md). It cleans up its own
# invitation either way.
set -uo pipefail

B="${MONACA_CONSOLE_URL:-https://logto.lincube.top}"
ORG="${ORG:-acme}"
SINK="${SINK_CONTAINER:-monaca-smtp-sink}"
ADDR="invite-probe-$RANDOM@demo.localhost"

pass=0
fail=0
ok() { pass=$((pass + 1)); echo "PASS $1"; }
no() { fail=$((fail + 1)); echo "FAIL $1"; }

cd /opt/monaca
set -a
. ./.env
set +a
BASIC=$(printf 'monaca-admin:%s' "$MONACA_BOOTSTRAP_ADMIN_CLIENT_SECRET" | base64 -w0)
AT=$(curl -s -X POST "$B/t/demo/oauth2/token" -H "authorization: Basic $BASIC" \
  -H 'content-type: application/x-www-form-urlencoded' \
  --data-urlencode 'grant_type=client_credentials' --data-urlencode 'scope=monaca:admin' \
  --data-urlencode "resource=$MONACA_PUBLIC_BASE_URL/v1" | grep -o 'eyJ[A-Za-z0-9._-]*' | head -1)
[ -n "$AT" ] && ok "the probe has an admin token" || no "no admin token"

BEFORE=$(docker exec "$SINK" sh -c 'ls /tmp/mailbox 2>/dev/null | wc -l' 2>/dev/null || echo 0)
CREATED=$(curl -s -o /tmp/inv.json -w '%{http_code}' -X POST "$B/v1/orgs/$ORG/invitations" \
  -H "authorization: Bearer $AT" -H 'content-type: application/json' \
  -d "{\"email\":\"$ADDR\",\"role\":\"member\",\"locale\":\"zh-CN\"}")
[ "$CREATED" = "201" ] && ok "an invitation is created" || no "create -> $CREATED"
INV=$(grep -o '"id":"inv_[^"]*"' /tmp/inv.json | head -1 | sed 's/.*:"//; s/"//')

# The delivery loop ticks; give it room for one attempt plus the first retry.
for _ in $(seq 1 20); do
  NOW=$(docker exec "$SINK" sh -c 'ls /tmp/mailbox 2>/dev/null | wc -l' 2>/dev/null || echo 0)
  [ "$NOW" -gt "$BEFORE" ] && break
  sleep 2
done

LATEST=$(docker exec "$SINK" sh -c 'ls -t /tmp/mailbox/* 2>/dev/null | head -1' 2>/dev/null)
if [ -z "$LATEST" ]; then
  no "no mail arrived within 40s (is $SINK attached to the running server container?)"
else
  ok "a message arrived"
  docker exec "$SINK" cat "$LATEST" > /tmp/inv.eml 2>/dev/null
  grep -qi "To: .*$ADDR" /tmp/inv.eml && ok "it is addressed to the invited address" || no "addressed elsewhere"
  # A localized subject is MIME-encoded; the encoded-word prefix proves it is not plain ASCII.
  grep -q 'Subject: =?utf-8?b?' /tmp/inv.eml && ok "the subject is localized, not ASCII" || no "subject is not encoded"
  # The subject is MIME-encoded (that is the previous assertion), so its text has to be decoded
  # before it can be read. Grepping the raw file for Chinese would always miss.
  SUBJECT=$(grep -m1 '^Subject:' /tmp/inv.eml)
  DECODED=$(echo "$SUBJECT" | grep -o '=?utf-8?b?[^?]*?=' | sed 's/.*b?//; s/?=//' |
    while read -r chunk; do printf '%s' "$chunk" | base64 -d 2>/dev/null; done)
  echo "$DECODED" | grep -q '邀请' && ok "the subject says, in Chinese, that this is an invitation" ||
    no "decoded subject: $DECODED"
fi

if [ -n "$INV" ]; then
  C=$(curl -s -o /dev/null -w '%{http_code}' -X DELETE "$B/v1/orgs/$ORG/invitations/$INV" \
    -H "authorization: Bearer $AT")
  [ "$C" = "204" ] && ok "the probe removes its own invitation" || no "revoke -> $C"
fi

rm -f /tmp/inv.json /tmp/inv.eml
echo "PASS=$pass FAIL=$fail"
[ "$fail" -eq 0 ]
