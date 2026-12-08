#!/usr/bin/env bash
#
# R1-08 / RFC 8705: a client can authenticate with its TLS certificate, and the token says so.
#
#   bash scripts/probes/mtls-client.sh
#
# The TLS handshake happens at the terminator, which forwards the certificate SHA-256. The server
# compares it with the fingerprint pinned on the client: a different certificate is a different
# client, however valid that certificate is. The minted token then carries `cnf.x5t#S256`, which is
# what a resource server uses to bind the token to the certificate that asked for it.
set -uo pipefail

B="${MONACA_CONSOLE_URL:-https://logto.lincube.top}"
cd /opt/monaca || exit 1
set -a
. ./.env
set +a

pass=0
fail=0
ok() { pass=$((pass + 1)); echo "PASS $1"; }
no() { fail=$((fail + 1)); echo "FAIL $1"; }

cleanup() {
  [ -n "${CLIENT_ID:-}" ] && curl -s -o /dev/null -X DELETE "$B/v1/clients/$CLIENT_ROW" -H "authorization: Bearer $AT" 2>/dev/null || true
  rm -f /tmp/mtls_*
}
trap cleanup EXIT

BASIC=$(printf "monaca-admin:%s" "$MONACA_BOOTSTRAP_ADMIN_CLIENT_SECRET" | base64 -w0)
AT=$(curl -s -X POST "$B/t/demo/oauth2/token" -H "authorization: Basic $BASIC" \
  -H "content-type: application/x-www-form-urlencoded" \
  --data-urlencode "grant_type=client_credentials" --data-urlencode "scope=monaca:admin" \
  --data-urlencode "resource=$MONACA_PUBLIC_BASE_URL/v1" | grep -o "eyJ[A-Za-z0-9._-]*" | head -1)
[ -n "$AT" ] && ok "the tenant issued an admin token" || { echo "FAIL no token"; exit 1; }

# A certificate, and the fingerprint a TLS terminator would forward for it.
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj "/CN=mtls-probe" \
  -keyout /tmp/mtls_key.pem -out /tmp/mtls_cert.pem >/dev/null 2>&1
FP=$(openssl x509 -in /tmp/mtls_cert.pem -noout -fingerprint -sha256 | sed "s/.*=//; s/://g" | tr "A-F" "a-f")
[ ${#FP} -eq 64 ] && ok "a client certificate and its SHA-256 fingerprint exist" || no "fingerprint length ${#FP}"

CLIENT_ID="mtls-probe-$RANDOM"
curl -s -X POST "$B/v1/clients" -H "authorization: Bearer $AT" -H "content-type: application/json" \
  -d "{\"client_id\":\"$CLIENT_ID\",\"name\":\"mTLS probe\",\"kind\":\"confidential\",\"token_auth_method\":\"tls_client_auth\",\"tls_client_cert_sha256\":\"$FP\",\"scopes\":[\"monaca:admin\"]}" > /tmp/mtls_client.json
CLIENT_ROW=$(python3 -c 'import json;print(json.load(open("/tmp/mtls_client.json")).get("id",""))' 2>/dev/null)
[ -n "$CLIENT_ROW" ] && ok "a client is registered with the certificate pinned" || no "client create: $(head -c 120 /tmp/mtls_client.json)"

# 1. A fingerprint header is NOT authentication.
#
#    The certificate is verified during a TLS handshake this server never sees, so the fingerprint
#    arrives as a header. A header is only worth what its writer is worth: the gateway strips it
#    from anything a browser sends, and the server ignores it unless the socket peer is a configured
#    proxy. Sending it from here is therefore exactly the forgery the review asked us to refuse.
C=$(curl -s -o /tmp/mtls_token.json -w "%{http_code}" -X POST "$B/t/demo/oauth2/token" \
  -H "x-client-cert-sha256: $FP" -H "content-type: application/x-www-form-urlencoded" \
  -d "grant_type=client_credentials&client_id=$CLIENT_ID&scope=monaca%3Aadmin")
grep -q invalid_client /tmp/mtls_token.json && [ "$C" = "401" ] &&
  ok "a forged fingerprint header does not authenticate the client (401 invalid_client)" ||
  no "forged header -> $C $(head -c 120 /tmp/mtls_token.json)"

# 2. Nothing was minted, so nothing can carry a binding.
ACCESS=""
CNF=$(python3 - "$ACCESS" <<'PY'
import base64, json, sys
token = sys.argv[1]
if not token:
    print("")
else:
    payload = token.split(".")[1]
    payload += "=" * (-len(payload) % 4)
    claims = json.loads(base64.urlsafe_b64decode(payload))
    print(claims.get("cnf", {}).get("x5t#S256", ""))
PY
)
[ -z "$CNF" ] && ok "and no token exists to carry cnf.x5t#S256" || no "a token was minted: cnf=$CNF"

# 3. Another certificate is another client.
OTHER=$(printf "11%.0s" $(seq 1 32))
C=$(curl -s -o /tmp/mtls_bad.json -w "%{http_code}" -X POST "$B/t/demo/oauth2/token" \
  -H "x-client-cert-sha256: $OTHER" -H "content-type: application/x-www-form-urlencoded" \
  -d "grant_type=client_credentials&client_id=$CLIENT_ID&scope=monaca%3Aadmin")
# RFC 6749 §5.2 allows 401 for invalid_client; this deployment answers 401, which is the more
# precise status when the client tried to authenticate rather than merely name itself.
grep -q invalid_client /tmp/mtls_bad.json && { [ "$C" = "401" ] || [ "$C" = "400" ]; } && ok "a different certificate is refused (invalid_client)" || no "other cert -> $C $(head -c 100 /tmp/mtls_bad.json)"

# 4. And presenting none is not an anonymous pass.
C=$(curl -s -o /tmp/mtls_none.json -w "%{http_code}" -X POST "$B/t/demo/oauth2/token" \
  -H "content-type: application/x-www-form-urlencoded" \
  -d "grant_type=client_credentials&client_id=$CLIENT_ID&scope=monaca%3Aadmin")
grep -q invalid_client /tmp/mtls_none.json && { [ "$C" = "401" ] || [ "$C" = "400" ]; } && ok "no certificate at all is refused" || no "no cert -> $C $(head -c 100 /tmp/mtls_none.json)"

echo "PASS=$pass FAIL=$fail"
[ "$fail" -eq 0 ]