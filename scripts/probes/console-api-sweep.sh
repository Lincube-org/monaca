#!/usr/bin/env bash
#
# Every endpoint the console calls, exercised as a real account through the real BFF.
#
# The unit tests prove each handler; this proves the *path the browser takes*: same-origin cookie,
# BFF session, bearer exchange, org context. Several defects lived exactly here and nowhere else
# (a session with no org, an account with no management role), and none of them were visible from
# the server's own tests.
#
# Runs on the deploy host, where /opt/monaca/.env holds the console URL:
#
#   bash scripts/probes/console-api-sweep.sh
#
# Provide EMAIL/PASSWORD to test another account; defaults are the demo account.
set -uo pipefail

B="${MONACA_CONSOLE_URL:-https://logto.lincube.top}"
EMAIL="${EMAIL:-demo@demo.localhost}"
PASSWORD="${PASSWORD:-Testpass}"
J="$(mktemp)"

pass=0
fail=0
ok() { pass=$((pass + 1)); echo "PASS $1"; }
no() { fail=$((fail + 1)); echo "FAIL $1"; }

# --- sign in the way a browser does: /bff/login -> authorize -> sign-in -> /bff/callback --------
AUTHURL=$(curl -s -c "$J" -o /dev/null -D - "$B/bff/login" | tr -d '\r' | sed -n 's/^[Ll]ocation: //p')
if [ -z "$AUTHURL" ]; then
  echo "FAIL /bff/login did not redirect"; exit 1
fi
IID=$(curl -s -b "$J" -c "$J" -o /dev/null -D - "$AUTHURL" | tr -d '\r' | sed -n 's/^[Ll]ocation: //p' |
  sed -n 's/.*interaction=\([^&]*\).*/\1/p')
RED=$(curl -s -b "$J" -c "$J" -X POST "$B/t/demo/interaction/$IID/sign-in" \
  -H 'content-type: application/json' \
  -d "{\"email\":\"$EMAIL\",\"password\":\"$PASSWORD\"}" |
  sed -n 's/.*"redirect_to":"\([^"]*\)".*/\1/p')
curl -s -b "$J" -c "$J" -o /dev/null "$RED"

SESSION=$(curl -s -b "$J" "$B/bff/session")
echo "$SESSION" | grep -q '"authenticated":true' && ok "the BFF holds a session" || no "no session: $SESSION"
echo "$SESSION" | grep -q '"slug":"acme"' && ok "the session carries the org" || no "session has no org: $SESSION"

# Cookie attributes. A session cookie a script can read is a session cookie an XSS can steal; a
# cookie without Secure is one a downgrade can leak. curl's jar records HttpOnly with a #HttpOnly_
# prefix and Secure in the fourth column, so both are checkable without a browser.
grep -q '#HttpOnly_' "$J" && ok "the session cookie is HttpOnly" || no "the session cookie is readable by scripts"
# curl's jar is tab-separated: domain, tailmatch, path, secure, expires, name, value. The fourth
# field is the Secure flag; `grep -E '\\s'` is not portable, so read the column instead.
awk '$4=="TRUE" && $6 ~ /monaca_session/ {found=1} END{exit !found}' "$J" &&
  ok "the session cookie is Secure" || no "the session cookie is not Secure"
# SameSite is not in curl's jar at all, so there is nothing to assert here — the browser check
# (Network.getAllCookies) reports Lax on both session cookies. Saying "PASS" for a check that
# inspects nothing is the kind of assertion this project keeps having to delete.
echo "note: SameSite is not recorded by curl; verified in the browser as Lax on both hosts"

# --- every list the console renders -------------------------------------------------------------
for P in \
  /bff/api/clients /bff/api/orgs /bff/api/accounts /bff/api/resources /bff/api/roles \
  /bff/api/connectors /bff/api/sso-connectors /bff/api/webhooks /bff/api/email-templates \
  /bff/api/message-templates /bff/api/rate-limits /bff/api/sign-in-experience \
  /bff/api/email-connector /bff/api/sms-connector /bff/api/tenant /bff/api/tenant-domains \
  /bff/api/orgs/acme /bff/api/orgs/acme/members /bff/api/orgs/acme/invitations \
  /bff/api/orgs/acme/email-domains /bff/api/orgs/acme/roles /bff/api/orgs/acme/agents \
  /bff/api/orgs/acme/grants /bff/api/orgs/acme/audit /bff/api/audit \
  /bff/api/orgs/acme/audit/verify /bff/api/audit/verify /bff/api/delivery/queue; do
  C=$(curl -s -b "$J" -o /dev/null -w '%{http_code}' "$B$P")
  [ "$C" = "200" ] && ok "$P" || no "$P -> $C"
done

# --- the audit chain is verifiable from the console's own call ----------------------------------
VERIFY=$(curl -s -b "$J" "$B/bff/api/orgs/acme/audit/verify")
echo "$VERIFY" | grep -q '"first_broken":null' && ok "the org audit chain verifies" || no "chain broken: $VERIFY"

# The tenant chain is a different chain with its own head; it is verified by its own endpoint.
TENANT_VERIFY=$(curl -s -b "$J" "$B/bff/api/audit/verify")
echo "$TENANT_VERIFY" | grep -q '"first_broken":null' && ok "the tenant audit chain verifies" || no "tenant chain broken: $TENANT_VERIFY"

# The delivery queue has to answer with the shape the console reads, not merely 200: a page that
# silently loses `by_channel` renders an empty card and nobody notices.
QUEUE=$(curl -s -b "$J" "$B/bff/api/delivery/queue")
echo "$QUEUE" | grep -q '"by_channel"' && ok "the delivery queue reports per channel" || no "queue shape: $QUEUE"
echo "$QUEUE" | grep -q '"unrouted"' && ok "the queue separates unrouted messages from retries" || no "no unrouted field"

rm -f "$J"
echo "PASS=$pass FAIL=$fail"
[ "$fail" -eq 0 ]
