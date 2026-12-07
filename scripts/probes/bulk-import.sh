#!/usr/bin/env bash
#
# Bulk import: a dry run changes nothing, an apply creates what it promised, the same idempotency key
# does not duplicate the work, and an export can be fed straight back.
#
#   bash scripts/probes/bulk-import.sh
#
# The last one is the property that matters for a data migration: if the export cannot be re-imported
# as a no-op, then "export, fix, re-import" — the only recovery path an operator has — rewrites rows
# it should have left alone.
set -uo pipefail

B="${MONACA_CONSOLE_URL:-https://logto.lincube.top}"
TAG="bulk-$RANDOM"
EMAILS=""

pass=0
fail=0
ok() { pass=$((pass + 1)); echo "PASS $1"; }
no() { fail=$((fail + 1)); echo "FAIL $1"; }

cleanup() {
  if [ -n "$EMAILS" ]; then
    curl -s -H "authorization: Bearer $AT" "$B/v1/accounts?limit=200" > /tmp/bi_all.json 2>/dev/null || true
    python3 - "$EMAILS" <<'PY' 2>/dev/null | while read -r id email; do
import json, sys
wanted = set(sys.argv[1].split())
for row in json.load(open('/tmp/bi_all.json'))['items']:
    if row['email'] in wanted:
        print(row['id'], row['email'])
PY
      curl -s -o /dev/null -X DELETE "$B/v1/accounts/$id?confirm=$email" -H "authorization: Bearer $AT" 2>/dev/null || true
    done
  fi
  rm -f /tmp/bi_*.json /tmp/bi_doc.json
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

EMAILS="$TAG-1@demo.localhost $TAG-2@demo.localhost $TAG-3@demo.localhost"
python3 - "$EMAILS" <<'PY'
import json, sys
open('/tmp/bi_doc.json', 'w').write(json.dumps(
    {"accounts": [{"email": e, "display_name": e.split('@')[0]} for e in sys.argv[1].split()]}))
PY

# 1. A dry run plans and creates nothing.
C=$(curl -s -o /tmp/bi_dry.json -w '%{http_code}' -X POST "$B/v1/accounts/import?dry_run=true" \
  -H "authorization: Bearer $AT" -H 'content-type: application/json' --data-binary @/tmp/bi_doc.json)
V=$(python3 -c "import json;d=json.load(open('/tmp/bi_dry.json'));print(f\"{d['dry_run']} {d['would_create']} {d['created']}\")" 2>/dev/null)
[ "$C" = "200" ] && [ "$V" = "True 3 0" ] && ok "a dry run plans three and creates none" || no "dry run: $C $V"
COUNT=$(curl -s -H "authorization: Bearer $AT" "$B/v1/accounts?query=$TAG" |
  python3 -c 'import json,sys;print(len(json.load(sys.stdin)["items"]))' 2>/dev/null)
[ "$COUNT" = "0" ] && ok "nothing exists after the dry run" || no "the dry run created $COUNT accounts"

# 2. An apply creates them.
KEY="bulk-probe-$RANDOM"
C=$(curl -s -o /tmp/bi_apply.json -w '%{http_code}' -X POST "$B/v1/accounts/import" \
  -H "authorization: Bearer $AT" -H 'content-type: application/json' -H "idempotency-key: $KEY" \
  --data-binary @/tmp/bi_doc.json)
CREATED=$(python3 -c "import json;print(json.load(open('/tmp/bi_apply.json'))['created'])" 2>/dev/null)
[ "$C" = "200" ] && [ "$CREATED" = "3" ] && ok "the apply creates three" || no "apply: $C created=$CREATED"

# 3. The same idempotency key does not do the work twice.
C=$(curl -s -o /tmp/bi_again.json -w '%{http_code}' -X POST "$B/v1/accounts/import" \
  -H "authorization: Bearer $AT" -H 'content-type: application/json' -H "idempotency-key: $KEY" \
  --data-binary @/tmp/bi_doc.json)
SAME=$(python3 -c "
import json
a = json.load(open('/tmp/bi_apply.json')).get('job')
b = json.load(open('/tmp/bi_again.json')).get('job')
print('same' if a and a == b else f'{a} != {b}')" 2>/dev/null)
COUNT=$(curl -s -H "authorization: Bearer $AT" "$B/v1/accounts?query=$TAG" |
  python3 -c 'import json,sys;print(len(json.load(sys.stdin)["items"]))' 2>/dev/null)
[ "$SAME" = "same" ] && [ "$COUNT" = "3" ] && ok "the same key replays the job without duplicating" || no "replay: $SAME, $COUNT accounts"

# 4. The export can be fed back: no creations, everything unchanged.
#
#    Only `active` rows may be imported — the importer refuses the whole document otherwise, on
#    purpose: re-importing an export must not resurrect an account someone deprovisioned. A tenant
#    with a disabled account therefore has an export that is *not* directly re-importable, so the
#    active rows are selected here and the refusal is asserted separately below.
curl -s -H "authorization: Bearer $AT" "$B/v1/accounts/export" > /tmp/bi_export.json
python3 - <<'PY'
import json
data = json.load(open('/tmp/bi_export.json'))
active = [row for row in data['accounts'] if (row.get('state') or 'active') == 'active']
open('/tmp/bi_back.json', 'w').write(json.dumps({"accounts": active}))
open('/tmp/bi_disabled.json', 'w').write(json.dumps({"accounts": [
    {"email": "disabled-row@demo.localhost", "display_name": "disabled", "state": "disabled"}]}))
PY
curl -s -o /tmp/bi_rt.json -X POST "$B/v1/accounts/import?dry_run=true" \
  -H "authorization: Bearer $AT" -H 'content-type: application/json' --data-binary @/tmp/bi_back.json
V=$(python3 -c "import json;d=json.load(open('/tmp/bi_rt.json'));print(f\"{d['would_create']} {d['unchanged']}\")" 2>/dev/null)
echo "$V" | awk '{exit !($1 == 0 && $2 > 0)}' &&
  ok "a re-imported export creates nothing and changes nothing" || no "round trip: $V"

# 4b. A disabled row is refused by name, so a deprovisioned account cannot come back this way.
C=$(curl -s -o /tmp/bi_dis.json -w "%{http_code}" -X POST "$B/v1/accounts/import?dry_run=true" \
  -H "authorization: Bearer $AT" -H 'content-type: application/json' --data-binary @/tmp/bi_disabled.json)
CODE=$(python3 -c "import json;d=json.load(open('/tmp/bi_dis.json'));print(d['errors'][0]['code'] if d.get('errors') else 'none')" 2>/dev/null)
[ "$C" = "200" ] && [ "$CODE" = "unsupported_state" ] &&
  ok "a disabled row is reported as unsupported_state, so a deprovisioned account cannot come back" || no "disabled row -> $C $CODE"

# 5. The stored report is readable.
JOB=$(python3 -c "import json;print(json.load(open('/tmp/bi_apply.json')).get('job') or '')" 2>/dev/null)
C=$(curl -s -o /tmp/bi_job.json -w '%{http_code}' -H "authorization: Bearer $AT" "$B/v1/accounts/imports/$JOB")
[ "$C" = "200" ] && ok "the import report is stored and readable" || no "job report -> $C"

echo "PASS=$pass FAIL=$fail"
[ "$fail" -eq 0 ]
