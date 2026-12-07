#!/usr/bin/env bash
#
# Did the other suites leave anything behind?
#
#   bash scripts/probes/hygiene.sh
#
# Every probe is supposed to clean up after itself, and three of them did not at first: a domain
# probe that revoked instead of deleting, an encrypted-assertion probe whose cleanup variable was
# never assigned, and a UI-tour assertion that added a hostname and walked away. Each was found by a
# person noticing a list that had grown. This suite notices instead.
#
# It does not demand an empty tenant — an operator's own configuration is not residue. It looks for
# the shapes a probe leaves.
set -uo pipefail

B="${MONACA_CONSOLE_URL:-https://logto.lincube.top}"
cd /opt/monaca || exit 1
set -a
. ./.env
set +a

BASIC=$(printf 'monaca-admin:%s' "$MONACA_BOOTSTRAP_ADMIN_CLIENT_SECRET" | base64 -w0)
AT=$(curl -s -X POST "$B/t/demo/oauth2/token" -H "authorization: Basic $BASIC" \
  -H 'content-type: application/x-www-form-urlencoded' \
  --data-urlencode 'grant_type=client_credentials' --data-urlencode 'scope=monaca:admin' \
  --data-urlencode "resource=$MONACA_PUBLIC_BASE_URL/v1" | grep -o 'eyJ[A-Za-z0-9._-]*' | head -1)
if [ -z "$AT" ]; then
  echo "FAIL the tenant did not issue an admin token"
  echo "PASS=0 FAIL=1"
  exit 1
fi

OUT=$(python3 - "$B" "$AT" <<'PY'
import json, re, subprocess, sys

B, AT = sys.argv[1], sys.argv[2]
COLLECTIONS = [
    ("tenant-domains", "host"),
    ("ldap-connectors", "connector_id"),
    ("saml-connectors", "connector_id"),
    ("hooks", "url"),
    ("custom-fields", "key"),
    ("workload-trust", "issuer"),
    ("api-keys", "name"),
    ("orgs/acme/agents", "name"),
    # Accounts too: a probe that creates one and forgets it leaves a row the export has to carry, and
    # an account with no email makes the export un-importable — which is how this line came to exist.
    ("accounts?limit=200", "email"),
    ("clients?limit=200", "client_id"),
]
# The shapes a probe leaves behind, whichever suite wrote it.
RESIDUE = re.compile(r"(probe|tour-|\\.probe\\.|^enc\\d|^ui-|shape-)", re.I)

for path, field in COLLECTIONS:
    out = subprocess.run(
        ["curl", "-s", "-H", "authorization: Bearer " + AT, B + "/v1/" + path],
        capture_output=True, text=True).stdout
    try:
        rows = json.loads(out).get("items", [])
    except ValueError:
        print("FAIL " + path + ": the list did not answer with JSON")
        continue
    def live(row):
        # A revoked credential is history, not residue: `DELETE /v1/api-keys/{id}` revokes on
        # purpose. What must not survive a run is a *usable* probe credential.
        if "active" in row:
            return bool(row["active"])
        if "enabled" in row:
            return bool(row["enabled"])
        if row.get("state") in ("revoked", "disabled"):
            return False
        return True

    matching = [row for row in rows if RESIDUE.search(str(row.get(field, "")))]
    leftovers = [str(row.get(field, "?")) for row in matching if live(row)]
    dead = len(matching) - len(leftovers)
    if leftovers:
        print("FAIL " + path + " still holds " + str(len(leftovers)) + " live: " + ", ".join(leftovers[:4]))
    elif dead:
        print("PASS " + path + " holds no live residue (" + str(dead) + " revoked row(s) of history)")
    else:
        print("PASS " + path + " holds no probe residue (" + str(len(rows)) + " row(s))")
PY
)

echo "$OUT"
pass=$(echo "$OUT" | grep -c '^PASS ' || true)
fail=$(echo "$OUT" | grep -c '^FAIL ' || true)
echo "PASS=$pass FAIL=$fail"
[ "$fail" -eq 0 ]
