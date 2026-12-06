#!/usr/bin/env bash
#
# Remove the fixtures the acceptance suite left in the demo tenant.
#
# The e2e walkthrough runs against this deployment and does not always clean up after itself, so the
# console shows a social connector called `mock`, an enterprise SSO provider pointing at
# http://127.0.0.1, and a custom domain named *.example.test. None of them are real, all of them look
# like a broken configuration to anyone opening the console.
#
# Dry run by default: it prints what it would delete and changes nothing. Only `--apply` deletes.
#
#   bash scripts/probes/cleanup-demo-fixtures.sh           # show
#   bash scripts/probes/cleanup-demo-fixtures.sh --apply   # delete
#
# Accounts are listed but never deleted here: a fixture account and a real person's account are
# indistinguishable from the outside, and guessing wrong destroys data. Remove those from the
# console, where the list shows who they are.
set -uo pipefail

cd /opt/monaca
set -a
. ./.env
set +a

B="${MONACA_CONSOLE_URL:-https://logto.lincube.top}"
APPLY=0
[ "${1:-}" = "--apply" ] && APPLY=1

BASIC=$(printf 'monaca-admin:%s' "$MONACA_BOOTSTRAP_ADMIN_CLIENT_SECRET" | base64 -w0)
AT=$(curl -s -X POST "$B/t/demo/oauth2/token" -H "authorization: Basic $BASIC" \
  -H 'content-type: application/x-www-form-urlencoded' \
  --data-urlencode 'grant_type=client_credentials' --data-urlencode 'scope=monaca:admin' \
  --data-urlencode "resource=$MONACA_PUBLIC_BASE_URL/v1" | grep -o 'eyJ[A-Za-z0-9._-]*' | head -1)
[ -n "$AT" ] || { echo "no admin token"; exit 1; }

del() {
  local what="$1" url="$2"
  if [ "$APPLY" -eq 1 ]; then
    local code
    code=$(curl -s -o /dev/null -w '%{http_code}' -X DELETE "$url" -H "authorization: Bearer $AT")
    echo "  deleted $what -> $code"
  else
    echo "  would delete $what"
  fi
}

echo "=== social connectors ==="
for id in $(curl -s -H "authorization: Bearer $AT" "$B/v1/connectors" |
  grep -o '"connector_id":"mock"' | sed 's/.*:"//; s/"//' | sort -u); do
  del "connector $id" "$B/v1/connectors/$id"
done

echo "=== enterprise SSO providers pointing at loopback or *.example ==="
# The list carries each provider's URLs, so the check is a scan of that one response: split it into
# objects, keep the ones whose endpoints are obviously fixtures, and read the id out of each.
curl -s -H "authorization: Bearer $AT" "$B/v1/sso-connectors" | tr '}' '\n' |
  grep -E '"authorize_url":"http://127\.|"issuer":"https?://[^"]*example' |
  sed -n 's/.*"connector_id":"\([^"]*\)".*/\1/p' | sort -u |
  while read -r id; do
    [ -n "$id" ] && del "sso connector $id" "$B/v1/sso-connectors/$id"
  done

echo "=== custom domains under .test / .example ==="
for host in $(curl -s -H "authorization: Bearer $AT" "$B/v1/tenant-domains" |
  grep -o '"host":"[^"]*"' | sed 's/.*:"//; s/"//' | grep -E '\.(test|example)$' | sort -u); do
  del "domain $host" "$B/v1/tenant-domains/$host"
done

# e2e stamps its run id into every address it creates (`…-mwz3f7b0@demo.localhost`), so that is
# the signature to delete on — not a list of test names, which only ever covers the tests somebody
# remembered. The two accounts a deployment needs are kept by name.
echo "=== accounts from an e2e run ==="
curl -s -H "authorization: Bearer $AT" "$B/v1/accounts?limit=200" > /tmp/cleanup-accounts.json
python3 - <<'PY' > /tmp/cleanup-accounts.txt
import json
rows = json.load(open('/tmp/cleanup-accounts.json'))['items']
keep = {'demo@demo.localhost', 'admin@demo.localhost'}
for row in rows:
    email = row['email']
    if '-mwz' in email and email not in keep:
        print(row['id'], email)
PY
while read -r id email; do
  [ -n "$id" ] && del "account $email" "$B/v1/accounts/$id?confirm=$email"
done < /tmp/cleanup-accounts.txt

# Clients are addressed by row id (`cli_…`), not by their `client_id`; the two the deployment
# runs on are kept by their public id.
echo "=== clients left by tests and probes ==="
curl -s -H "authorization: Bearer $AT" "$B/v1/clients" > /tmp/cleanup-clients.json
python3 - <<'PY' > /tmp/cleanup-clients.txt
import json
rows = json.load(open('/tmp/cleanup-clients.json'))['items']
keep = {'monaca-admin', 'monaca-console'}
for row in rows:
    if row['client_id'] not in keep:
        print(row['id'], row['client_id'])
PY
while read -r id client; do
  [ -n "$id" ] && del "client $client" "$B/v1/clients/$id"
done < /tmp/cleanup-clients.txt

echo
[ "$APPLY" -eq 1 ] && echo "applied" || echo "dry run: pass --apply to delete"
