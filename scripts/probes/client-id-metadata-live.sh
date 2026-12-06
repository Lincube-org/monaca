#!/usr/bin/env bash
#
# Client ID Metadata Documents, the positive path — on the real deployment.
#
# The e2e probe (client-id-metadata.sh) proves the refusals with its own server on http; the case it
# cannot reach is the one that matters most: an https document that is fetched, materialized, and
# used to continue an authorize. That needs a public https host, which is what a deployment is.
#
# The probe publishes a document in the console's web root, drives an authorize with the URL as the
# client id, checks what was materialized, and removes both again.
#
#   bash scripts/probes/client-id-metadata-live.sh
set -uo pipefail

B="${MONACA_CONSOLE_URL:-https://logto.lincube.top}"
ROOT="${WEB_ROOT:-/opt/monaca/web/console}"
NAME="client-metadata-probe.json"
DOC_URL="$B/$NAME"

pass=0
fail=0
ok() { pass=$((pass + 1)); echo "PASS $1"; }
no() { fail=$((fail + 1)); echo "FAIL $1"; }

cleanup() {
  rm -f "$ROOT/$NAME"
  docker exec monaca-dev-postgres-1 psql -U monaca -d mt_z2dm1bj7 -q \
    -c "delete from tenant.clients where metadata_url is not null" >/dev/null 2>&1 || true
}
trap cleanup EXIT

cat > "$ROOT/$NAME" <<JSON
{
  "client_id": "$DOC_URL",
  "client_name": "Metadata Probe",
  "redirect_uris": ["$B/bff/callback"],
  "grant_types": ["authorization_code"],
  "response_types": ["code"],
  "token_endpoint_auth_method": "none",
  "scope": "openid profile"
}
JSON
chmod 644 "$ROOT/$NAME"

# 1. The document is actually reachable — otherwise everything after it proves nothing.
curl -s -m 10 "$DOC_URL" | grep -q '"client_id"' && ok "the probe publishes a metadata document" || no "document not served"

# 2. An authorize naming that URL as the client id is materialized and continues to sign-in.
URL_ENC=$(python3 -c "import urllib.parse,sys; print(urllib.parse.quote(sys.argv[1], safe=''))" "$DOC_URL")
LOC=$(curl -s -o /dev/null -D - -m 20 \
  "$B/t/demo/oauth2/authorize?response_type=code&client_id=$URL_ENC&redirect_uri=$B%2Fbff%2Fcallback&scope=openid%20profile&state=meta&code_challenge=abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG&code_challenge_method=S256" |
  tr -d '\r' | sed -n 's/^[Ll]ocation: //p')
echo "$LOC" | grep -q 'interaction=' && ok "the client is materialized and the flow continues" || no "authorize: $LOC"

# 3. What landed carries the document's scopes — the field that was silently dropped.
SCOPES=$(docker exec monaca-dev-postgres-1 psql -U monaca -d mt_z2dm1bj7 -t -A \
  -c "select array_to_string(scopes, ',') from tenant.clients where metadata_url = '$DOC_URL'")
[ "$SCOPES" = "openid,profile" ] && ok "the materialized client carries the document's scopes" || no "scopes stored as: ${SCOPES:-none}"

# 4. The row is bound to the URL it came from.
COUNT=$(docker exec monaca-dev-postgres-1 psql -U monaca -d mt_z2dm1bj7 -t -A \
  -c "select count(*) from tenant.clients where metadata_url = client_id")
[ "$COUNT" = "1" ] && ok "metadata_url and client_id are the same URL" || no "metadata_url != client_id"

echo "PASS=$pass FAIL=$fail"
[ "$fail" -eq 0 ]
