#!/usr/bin/env bash
#
# A SAML sign-in, end to end: a synthetic IdP, a signed assertion, a session.
#
#   bash scripts/probes/saml-signin.sh
#
# Requires `openssl`, `xmlsec1` and `python3`. The whole point is that no unit test covers this: an
# assertion that validates but produces no session is indistinguishable from a working SP until
# somebody posts one.
#
# The two details that matter (both were learned the hard way, see docs/saml-synthetic-idp.md):
#   * the **Assertion** must be signed, not the Response envelope;
#   * xmlsec needs `--id-attr:ID Assertion` to resolve `Reference URI="#{assertion-id}"`.
set -uo pipefail

B="${MONACA_CONSOLE_URL:-https://logto.lincube.top}"
A="${MONACA_AUTH_UI_URL:-https://auth.lincube.top}"
CONNECTOR="probe-idp-$RANDOM"
DOMAIN="probe$RANDOM.local"
EMAIL="saml-probe@$DOMAIN"
WORK=/tmp/saml-probe

pass=0
fail=0
ok() { pass=$((pass + 1)); echo "PASS $1"; }
no() { fail=$((fail + 1)); echo "FAIL $1"; }

for tool in openssl xmlsec1 python3 curl; do
  command -v "$tool" >/dev/null || { echo "SKIP: $tool is not installed"; exit 3; }
done

cleanup() {
  [ -n "${ACCOUNT:-}" ] && curl -s -o /dev/null -X DELETE "$B/v1/accounts/$ACCOUNT?confirm=$EMAIL" -H "authorization: Bearer $AT" 2>/dev/null || true
  [ -n "${CONNECTOR:-}" ] && curl -s -o /dev/null -X DELETE "$B/v1/saml-connectors/$CONNECTOR" -H "authorization: Bearer $AT" 2>/dev/null || true
  [ -n "${AT:-}" ] && curl -s -o /dev/null -X PATCH "$B/v1/sign-in-experience" -H "authorization: Bearer $AT" \
    -H 'content-type: application/json' -d '{"single_sign_on_enabled":false}' 2>/dev/null || true
  rm -rf "$WORK"
}
trap cleanup EXIT

mkdir -p "$WORK"
cd /opt/monaca
set -a
. ./.env
set +a
BASIC=$(printf 'monaca-admin:%s' "$MONACA_BOOTSTRAP_ADMIN_CLIENT_SECRET" | base64 -w0)
AT=$(curl -s -X POST "$B/t/demo/oauth2/token" -H "authorization: Basic $BASIC" \
  -H 'content-type: application/x-www-form-urlencoded' \
  --data-urlencode 'grant_type=client_credentials' --data-urlencode 'scope=monaca:admin' \
  --data-urlencode "resource=$MONACA_PUBLIC_BASE_URL/v1" | grep -o 'eyJ[A-Za-z0-9._-]*' | head -1)

# Single sign-on must be switched on for the tenant. This probe passed for a while only because another
# probe happened to leave it on; when that one cleaned up after itself, this one started answering 403.
C=$(curl -s -o /dev/null -w '%{http_code}' -X PATCH "$B/v1/sign-in-experience" -H "authorization: Bearer $AT" \
  -H 'content-type: application/json' -d '{"single_sign_on_enabled":true}')
[ "$C" = "200" ] && ok "single sign-on is enabled for the tenant" || no "enable sso -> $C"

# 1. A synthetic IdP.
openssl req -x509 -newkey rsa:2048 -keyout "$WORK/idp.key" -out "$WORK/idp.crt" -days 1 -nodes \
  -subj "/CN=synthetic-idp" >/dev/null 2>&1
CERT=$(openssl x509 -in "$WORK/idp.crt" -outform PEM | grep -v '^-----' | tr -d '\n')
cat > "$WORK/metadata.xml" <<XMLEOF
<?xml version="1.0"?>
<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="https://$DOMAIN/metadata">
  <IDPSSODescriptor WantAuthnRequestsSigned="false" protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
    <KeyDescriptor use="signing"><ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:X509Data><ds:X509Certificate>$CERT</ds:X509Certificate></ds:X509Data></ds:KeyInfo></KeyDescriptor>
    <NameIDFormat>urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress</NameIDFormat>
    <SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://$DOMAIN/sso"/>
  </IDPSSODescriptor>
</EntityDescriptor>
XMLEOF
python3 - <<PY
import json
json.dump({"connector_id": "$CONNECTOR", "display_name": "Probe IdP",
           "metadata_xml": open("$WORK/metadata.xml").read(),
           "email_domains": ["$DOMAIN"]}, open("$WORK/body.json", "w"))
PY
C=$(curl -s -o "$WORK/created.json" -w '%{http_code}' -X POST "$B/v1/saml-connectors" \
  -H "authorization: Bearer $AT" -H 'content-type: application/json' --data-binary @"$WORK/body.json")
[ "$C" = "201" ] && ok "a synthetic IdP is registered" || no "connector -> $C"

# 2..5 in one Python run: start the flow, sign an assertion, post it.
OUT=$(python3 - "$B" "$A" "$CONNECTOR" "$EMAIL" "$WORK" "https://$DOMAIN/metadata" <<'PY'
import base64, zlib, re, urllib.parse, uuid, datetime, subprocess, os, sys
B, A, CONNECTOR, EMAIL, WORK, ENTITY = sys.argv[1:7]
JAR = os.path.join(WORK, "jar.txt")

def header(args):
    return subprocess.run(["curl", "-s", "-b", JAR, "-c", JAR, "-o", "/dev/null", "-D", "-", *args],
                          capture_output=True, text=True).stdout

def location(h):
    return next((l.split(": ", 1)[1].strip() for l in h.splitlines() if l.lower().startswith("location:")), "")

authz = (B + "/t/demo/oauth2/authorize?response_type=code&client_id=monaca-console&redirect_uri="
         + urllib.parse.quote(B + "/bff/callback", safe="")
         + "&scope=openid%20profile&state=s1&code_challenge=abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG"
           "&code_challenge_method=S256")
m = re.search(r"interaction=([^&]+)", location(header([authz])))
if not m:
    print("NO_INTERACTION"); sys.exit(0)
start = location(header([A + "/t/demo/sso/" + CONNECTOR + "/authorize?interaction=" + m.group(1)]))
q = urllib.parse.parse_qs(urllib.parse.urlparse(start).query)
if "SAMLRequest" not in q:
    print("NO_SSO:" + start[:160]); sys.exit(0)
req = zlib.decompress(base64.b64decode(q["SAMLRequest"][0]), -15).decode()
relay = q["RelayState"][0]
req_id = re.search(r'ID="([^"]+)"', req).group(1)
acs = re.search(r'AssertionConsumerServiceURL="([^"]+)"', req).group(1)
sp = re.search(r"<saml:Issuer>([^<]+)</saml:Issuer>", req).group(1)

now = datetime.datetime.now(datetime.timezone.utc)
f = lambda d: d.strftime("%Y-%m-%dT%H:%M:%SZ")
later, before = now + datetime.timedelta(minutes=5), now - datetime.timedelta(minutes=1)
respid, aid = "_" + str(uuid.uuid4()), "_" + str(uuid.uuid4())
plain = f'''<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="{respid}" Version="2.0" IssueInstant="{f(now)}" Destination="{acs}" InResponseTo="{req_id}">
  <saml:Issuer>{ENTITY}</saml:Issuer>
  <samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status>
  <saml:Assertion ID="{aid}" Version="2.0" IssueInstant="{f(now)}">
    <saml:Issuer>{ENTITY}</saml:Issuer>
    <saml:Subject>
      <saml:NameID Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress">{EMAIL}</saml:NameID>
      <saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer">
        <saml:SubjectConfirmationData InResponseTo="{req_id}" Recipient="{acs}" NotOnOrAfter="{f(later)}"/>
      </saml:SubjectConfirmation>
    </saml:Subject>
    <saml:Conditions NotBefore="{f(before)}" NotOnOrAfter="{f(later)}">
      <saml:AudienceRestriction><saml:Audience>{sp}</saml:Audience></saml:AudienceRestriction>
    </saml:Conditions>
    <saml:AuthnStatement AuthnInstant="{f(now)}" SessionIndex="{aid}">
      <saml:AuthnContext><saml:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport</saml:AuthnContextClassRef></saml:AuthnContext>
    </saml:AuthnStatement>
    <saml:AttributeStatement><saml:Attribute Name="email"><saml:AttributeValue>{EMAIL}</saml:AttributeValue></saml:Attribute></saml:AttributeStatement>
  </saml:Assertion>
</samlp:Response>'''
sig = ('<ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:SignedInfo>'
       '<ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>'
       '<ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/>'
       f'<ds:Reference URI="#{aid}"><ds:Transforms>'
       '<ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/>'
       '<ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/></ds:Transforms>'
       '<ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><ds:DigestValue/></ds:Reference>'
       '</ds:SignedInfo><ds:SignatureValue/><ds:KeyInfo><ds:X509Data><ds:X509Certificate/></ds:X509Data></ds:KeyInfo></ds:Signature>')
cut = plain.index("</saml:Issuer>", plain.index("<saml:Assertion")) + len("</saml:Issuer>")
open(os.path.join(WORK, "resp.xml"), "w").write(plain[:cut] + sig + plain[cut:])
signed = os.path.join(WORK, "signed.xml")
r = subprocess.run(["xmlsec1", "--sign", "--privkey-pem",
                    os.path.join(WORK, "idp.key") + "," + os.path.join(WORK, "idp.crt"),
                    "--id-attr:ID", "Assertion", "--output", signed,
                    os.path.join(WORK, "resp.xml")], capture_output=True, text=True)
if r.returncode != 0:
    print("SIGN_FAILED:" + r.stderr.strip().splitlines()[-1][:120]); sys.exit(0)
data = base64.b64encode(open(signed, "rb").read()).decode()
hdr = subprocess.run(["curl", "-s", "-b", JAR, "-c", JAR, "-o", os.path.join(WORK, "acs.html"),
                      "-D", "-", "-m", "20", "-X", "POST", acs,
                      "-H", "content-type: application/x-www-form-urlencoded",
                      "--data-urlencode", "SAMLResponse=" + data,
                      "--data-urlencode", "RelayState=" + relay],
                     capture_output=True, text=True).stdout
print("RESULT:" + (location(hdr) or "NO_LOCATION"))
PY
)

case "$OUT" in
  RESULT:*code=*) ok "the assertion is accepted and a code is issued" ;;
  RESULT:NO_LOCATION) no "the ACS answered without a redirect: $(head -c 200 "$WORK/acs.html" 2>/dev/null)" ;;
  SIGN_FAILED:*) no "signing failed: ${OUT#SIGN_FAILED:}" ;;
  NO_SSO:*) no "the SSO redirect carried no SAMLRequest: ${OUT#NO_SSO:}" ;;
  NO_INTERACTION) no "no interaction was created" ;;
  *) no "unexpected: $OUT" ;;
esac

# 6. The account was provisioned from the assertion.
sleep 1
ACCOUNT=$(curl -s -H "authorization: Bearer $AT" "$B/v1/accounts?query=saml-probe@" |
  python3 -c "import json,sys
rows = json.load(sys.stdin)['items']
hit = next((r['id'] for r in rows if r['email'] == '$EMAIL'), '')
print(hit)" 2>/dev/null)
[ -n "$ACCOUNT" ] && ok "the account was provisioned just in time" || no "no account was created for $EMAIL"

echo "PASS=$pass FAIL=$fail"
[ "$fail" -eq 0 ]
