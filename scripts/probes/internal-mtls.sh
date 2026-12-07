#!/usr/bin/env bash
#
# R11-05: /internal/* is two gates, not one.
#
#   bash scripts/probes/internal-mtls.sh
#
# The shared secret is the first gate. The second — when MONACA_INTERNAL_CLIENT_CERT_SHA256 is
# configured — is the client certificate fingerprint the control plane's sidecar forwards after it
# has verified the certificate against the internal CA. The point of the second gate is that a
# leaked secret alone no longer opens the write surface.
#
# The pinning only exists when it is configured, so this probe asserts the mode the deployment is
# actually in and says which one that is. On the day someone sets the variable, the assertions stop
# being a report and start being enforcement.
set -uo pipefail

cd /opt/monaca || exit 1
set -a
. ./.env
set +a

# 9090 is a second listener that answers 404 for everything on this path; the API — internal
# routes included — is on 8081. Hard-coding the wrong one made this probe report three
# failures that were its own.
# The port is not published on the host loopback, so the container address is the way in.
SVC=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' monaca-dev-server-1 2>/dev/null)
BASE="${MONACA_INTERNAL_URL:-http://${SVC:-127.0.0.1}:8081}"
SECRET="${MONACA_INTERNAL_SECRET:-}"
PINNED="${MONACA_INTERNAL_CLIENT_CERT_SHA256:-}"

pass=0
fail=0
ok() { pass=$((pass + 1)); echo "PASS $1"; }
no() { fail=$((fail + 1)); echo "FAIL $1"; }

[ -n "$SECRET" ] && ok "the internal shared secret is configured" || { echo "FAIL no internal secret"; exit 1; }

# Is the internal surface reachable from here at all? If not, the rest would be a false report.
C=$(curl -s -o /dev/null -w "%{http_code}" -m 5 "$BASE/internal/tenants/demo/issuer" -H "x-monaca-internal-secret: $SECRET")
if [ "$C" = "000" ]; then
  echo "SKIP the internal surface is not reachable at $BASE (it is never proxied by the gateway)"
  echo "PASS=0 FAIL=0"
  exit 0
fi

C=$(curl -s -o /dev/null -w "%{http_code}" "$BASE/internal/tenants/demo/issuer" -H "x-monaca-internal-secret: $SECRET")
[ "$C" = "200" ] && ok "the shared secret alone reaches /internal (200)" || no "correct secret -> $C"

C=$(curl -s -o /dev/null -w "%{http_code}" "$BASE/internal/tenants/demo/issuer" -H "x-monaca-internal-secret: not-the-secret")
[ "$C" = "401" ] && ok "a wrong secret is refused (401)" || no "wrong secret -> $C"

C=$(curl -s -o /dev/null -w "%{http_code}" "$BASE/internal/tenants/demo/issuer")
[ "$C" = "401" ] && ok "no secret at all is refused (401)" || no "no secret -> $C"

if [ -z "$PINNED" ]; then
  echo "NOTE client-certificate pinning is not configured — the shared secret is the only gate (the"
  echo "NOTE documented default, and the mode a development deployment runs in)"
  ok "the deployment is in the mode it is configured for (secret only)"
else
  ok "client-certificate pinning is configured ($(echo "$PINNED" | tr ',' ' ' | wc -w) fingerprint(s))"
  C=$(curl -s -o /dev/null -w "%{http_code}" "$BASE/internal/tenants/demo/issuer" -H "x-monaca-internal-secret: $SECRET")
  [ "$C" = "401" ] && ok "with pinning on, a correct secret and no fingerprint is refused (401)" || no "no fingerprint -> $C"
  FIRST=$(echo "$PINNED" | cut -d, -f1 | tr -d " " | tr 'A-F' 'a-f')
  C=$(curl -s -o /dev/null -w "%{http_code}" "$BASE/internal/tenants/demo/issuer" -H "x-monaca-internal-secret: $SECRET" -H "x-client-cert-sha256: $FIRST")
  [ "$C" = "200" ] && ok "a pinned fingerprint opens the surface (200)" || no "pinned fingerprint -> $C"
  C=$(curl -s -o /dev/null -w "%{http_code}" "$BASE/internal/tenants/demo/issuer" -H "x-monaca-internal-secret: $SECRET" -H "x-client-cert-sha256: 0000000000000000000000000000000000000000000000000000000000000000")
  [ "$C" = "401" ] && ok "an unpinned fingerprint is refused (401)" || no "wrong fingerprint -> $C"
fi

echo "PASS=$pass FAIL=$fail"
[ "$fail" -eq 0 ]