#!/usr/bin/env bash
#
# R4-04: an assertion that arrives encrypted to the SP certificate is decrypted and accepted.
#
#   bash scripts/probes/saml-encrypted.sh
#
# This is the positive case for ADR 0013, and it took three separate permissions to reach:
#
#   1. the connector has to opt in (`accept_encrypted_assertions`), which is our own gate;
#   2. the library has to be permitted to decrypt a session key RSA-OAEP transported to a *software*
#      key, and that capability is not even compiled in without the
#      `crypto-legacy-rsa-decryption` cargo feature;
#   3. the Response envelope has to be signed as well as the assertion inside it, because until it
#      decrypts, the library cannot see an assertion signature at all.
#
# The key pairs are generated here, so nothing survives a failed run.
set -uo pipefail

B="${MONACA_CONSOLE_URL:-https://logto.lincube.top}"
A="${MONACA_AUTH_UI_URL:-https://auth.lincube.top}"
W=/tmp/saml-enc-probe
DOMAIN="enc$$."
DOMAIN="enc$$.probe-domain.test"
CONNECTOR="enc$$"
EMAIL="user@${DOMAIN}"

pass=0
fail=0
ok() { pass=$((pass + 1)); echo "PASS $1"; }
no() { fail=$((fail + 1)); echo "FAIL $1"; }

cleanup() {
  # The connector only exists if the create step got that far; the flag comes from the Python half.
  [ "${CONNECTOR_CREATED:-0}" = "1" ] && curl -s -o /dev/null -X DELETE "$B/v1/saml-connectors/$CONNECTOR" \
    -H "authorization: Bearer $AT" 2>/dev/null || true
  # Look the account up by the email this probe chose, not by a variable that may never have been
  # assigned: an early exit used to leave the JIT account behind, and only the hygiene suite noticed.
  if [ -n "${EMAIL:-}" ]; then
    LEFT=$(curl -s -H "authorization: Bearer $AT" "$B/v1/accounts?query=$EMAIL" | grep -o "acc_[A-Za-z0-9]*" | head -1)
    [ -n "$LEFT" ] && curl -s -o /dev/null -G -X DELETE "$B/v1/accounts/$LEFT" \
      --data-urlencode "confirm=$EMAIL" -H "authorization: Bearer $AT" 2>/dev/null || true
  fi
  docker exec monaca-dev-postgres-1 psql -U monaca -d "${TENANT_DB:-mt_z2dm1bj7}" -c "delete from tenant.saml_sp_keys" >/dev/null 2>&1 || true
  rm -rf "$W"
}
trap cleanup EXIT

mkdir -p "$W"
# 1. Two key pairs: what the SP decrypts with, and what the IdP signs with.
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$W/sp.key" >/dev/null 2>&1
openssl req -x509 -new -key "$W/sp.key" -sha256 -days 2 -subj "/CN=synthetic-sp" -out "$W/sp.crt" >/dev/null 2>&1
# A third pair that the SP does not know: encrypting to it must be refused, not decrypted by luck.
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$W/wrong.key" >/dev/null 2>&1
openssl req -x509 -new -key "$W/wrong.key" -sha256 -days 2 -subj "/CN=wrong-key" -out "$W/wrong.crt" >/dev/null 2>&1
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$W/idp.key" >/dev/null 2>&1
openssl req -x509 -new -key "$W/idp.key" -sha256 -days 2 -subj "/CN=synthetic-idp" -out "$W/idp.crt" >/dev/null 2>&1
[ -s "$W/sp.crt" ] && [ -s "$W/idp.crt" ] && ok "two self-signed key pairs exist" || no "key generation failed"

cd /opt/monaca
set -a
. ./.env
set +a
BASIC=$(printf 'monaca-admin:%s' "$MONACA_BOOTSTRAP_ADMIN_CLIENT_SECRET" | base64 -w0)
AT=$(curl -s -X POST "$B/t/demo/oauth2/token" -H "authorization: Basic $BASIC" \
  -H 'content-type: application/x-www-form-urlencoded' \
  --data-urlencode 'grant_type=client_credentials' --data-urlencode 'scope=monaca:admin' \
  --data-urlencode "resource=$MONACA_PUBLIC_BASE_URL/v1" | grep -o 'eyJ[A-Za-z0-9._-]*' | head -1)

# The Python half prints its own PASS/FAIL lines; they are counted here so the suite has one verdict.
INNER=$(python3 - "$W" "$B" "$A" "$AT" "$DOMAIN" "$CONNECTOR" "$EMAIL" <<'PY'
import base64, datetime, json, os, re, subprocess, sys, urllib.parse, uuid, zlib

W, B, A, AT, DOMAIN, CONNECTOR, EMAIL = sys.argv[1:8]
NL = chr(10)
ENTITY = f"https://{DOMAIN}/metadata"
JAR = W + "/jar"
H = ["-H", "authorization: Bearer " + AT]
okay, bad = [], []

def curl(args, **kw):
    return subprocess.run(["curl", "-s"] + args, capture_output=True, text=True, **kw)

def location(args):
    out = subprocess.run(["curl", "-s", "-b", JAR, "-c", JAR, "-o", "/dev/null", "-D", "-"] + args,
                         capture_output=True, text=True).stdout
    return next((l.split(": ", 1)[1].strip() for l in out.splitlines() if l.lower().startswith("location:")), "")

def b64(b):
    return base64.b64encode(b).decode()

# The SP key pair the certificate belongs to. `sp.key` is PKCS#8 already, which is what the API wants.
json.dump({"private_key_pem": open(W + "/sp.key").read(), "cert_pem": open(W + "/sp.crt").read()},
          open(W + "/spbody.json", "w"))
code = curl(["-o", "/dev/null", "-w", "%{http_code}", "-X", "PUT", B + "/v1/saml/sp-key", *H,
             "-H", "content-type: application/json", "--data-binary", "@" + W + "/spbody.json"]).stdout
okay.append("the SP key pair is registered (R4-03)") if code == "200" else bad.append(f"sp-key -> {code}")
# The upload route exists to be read back: an operator has to be able to see which certificate is
# live, because it is the one an IdP must be pointed at.
readback = curl(["-H", "authorization: Bearer " + AT, B + "/v1/saml/sp-key"]).stdout
try:
    seen = json.loads(readback)
except ValueError:
    seen = {}
if seen.get("cert_pem", "").strip() == open(W + "/sp.crt").read().strip() and seen.get("created_at"):
    okay.append("the registered certificate reads back, with the time it was registered")
else:
    bad.append("sp-key read back: " + readback[:120])

cert = NL.join(l for l in subprocess.run(["openssl", "x509", "-in", W + "/idp.crt", "-outform", "PEM"],
               capture_output=True, text=True).stdout.splitlines() if not l.startswith("-----"))
meta = ('<?xml version="1.0"?>' + NL + '<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="' + ENTITY + '">' + NL +
  '  <IDPSSODescriptor WantAuthnRequestsSigned="false" protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">' + NL +
  '    <KeyDescriptor use="signing"><ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:X509Data><ds:X509Certificate>' +
  cert + '</ds:X509Certificate></ds:X509Data></ds:KeyInfo></KeyDescriptor>' + NL +
  '    <NameIDFormat>urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress</NameIDFormat>' + NL +
  '    <SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://' + DOMAIN + '/sso"/>' + NL +
  '  </IDPSSODescriptor>' + NL + '</EntityDescriptor>')
json.dump({"connector_id": CONNECTOR, "display_name": "Encrypted assertion probe", "metadata_xml": meta,
           "email_domains": [DOMAIN], "accept_encrypted_assertions": True}, open(W + "/conn.json", "w"))
code = curl(["-o", "/dev/null", "-w", "%{http_code}", "-X", "POST", B + "/v1/saml-connectors", *H,
             "-H", "content-type: application/json", "--data-binary", "@" + W + "/conn.json"]).stdout
okay.append("a connector accepts encrypted assertions") if code == "201" else bad.append(f"connector -> {code}")
print("CONNECTOR_CREATED=1" if code == "201" else "CONNECTOR_CREATED=0")
curl(["-o", "/dev/null", "-X", "PATCH", B + "/v1/sign-in-experience", *H,
      "-H", "content-type: application/json", "-d", '{"single_sign_on_enabled":true}'])

authz = (B + "/t/demo/oauth2/authorize?response_type=code&client_id=monaca-console&redirect_uri="
         + urllib.parse.quote(B + "/bff/callback", safe="")
         + "&scope=openid%20profile&state=s1&code_challenge=abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG&code_challenge_method=S256")
iid = re.search(r"interaction=([^&]+)", location([authz])).group(1)
sso = location([A + "/t/demo/sso/" + CONNECTOR + "/authorize?interaction=" + iid])
query = urllib.parse.parse_qs(urllib.parse.urlparse(sso).query)
request = zlib.decompress(base64.b64decode(query["SAMLRequest"][0]), -15).decode()
relay = query["RelayState"][0]
request_id = re.search(r'ID="([^"]+)"', request).group(1)
acs = re.search(r'AssertionConsumerServiceURL="([^"]+)"', request).group(1)
sp = re.search(r"<saml:Issuer>([^<]+)</saml:Issuer>", request).group(1)
okay.append("the SP asks the IdP for a signed assertion") if acs and request_id else bad.append("no AuthnRequest")

now = datetime.datetime.now(datetime.timezone.utc)
stamp = lambda d: d.strftime("%Y-%m-%dT%H:%M:%SZ")
later, before = now + datetime.timedelta(minutes=5), now - datetime.timedelta(minutes=1)
aid = "_" + str(uuid.uuid4())
assertion = (f'<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="{aid}" Version="2.0" IssueInstant="{stamp(now)}">'
  f'<saml:Issuer>{ENTITY}</saml:Issuer><saml:Subject>'
  f'<saml:NameID Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress">{EMAIL}</saml:NameID>'
  f'<saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer">'
  f'<saml:SubjectConfirmationData InResponseTo="{request_id}" Recipient="{acs}" NotOnOrAfter="{stamp(later)}"/>'
  f'</saml:SubjectConfirmation></saml:Subject>'
  f'<saml:Conditions NotBefore="{stamp(before)}" NotOnOrAfter="{stamp(later)}"><saml:AudienceRestriction>'
  f'<saml:Audience>{sp}</saml:Audience></saml:AudienceRestriction></saml:Conditions>'
  f'<saml:AuthnStatement AuthnInstant="{stamp(now)}"><saml:AuthnContext><saml:AuthnContextClassRef>'
  'urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport</saml:AuthnContextClassRef></saml:AuthnContext></saml:AuthnStatement>'
  f'<saml:AttributeStatement><saml:Attribute Name="email"><saml:AttributeValue>{EMAIL}</saml:AttributeValue></saml:Attribute></saml:AttributeStatement>'
  '</saml:Assertion>')
signature = ('<ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:SignedInfo>'
  '<ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>'
  '<ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/>'
  f'<ds:Reference URI="#{aid}"><ds:Transforms>'
  '<ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/>'
  '<ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/></ds:Transforms>'
  '<ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><ds:DigestValue/></ds:Reference>'
  '</ds:SignedInfo><ds:SignatureValue/><ds:KeyInfo><ds:X509Data><ds:X509Certificate/></ds:X509Data></ds:KeyInfo></ds:Signature>')
cut = assertion.index("</saml:Issuer>") + len("</saml:Issuer>")
open(W + "/a.xml", "w").write(assertion[:cut] + signature + assertion[cut:])
signed = subprocess.run(["xmlsec1", "--sign", "--privkey-pem", W + "/idp.key," + W + "/idp.crt",
                         "--id-attr:ID", "Assertion", "--output", W + "/as.xml", W + "/a.xml"],
                        capture_output=True, text=True)
okay.append("the assertion is signed") if signed.returncode == 0 else bad.append("sign failed: " + signed.stderr[:80])

from cryptography import x509 as cx509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

raw = open(W + "/as.xml", "rb").read()
body = (raw.split(b"?>", 1)[1] if raw.startswith(b"<?xml") else raw).strip()
sp_cert = cx509.load_pem_x509_certificate(open(W + "/sp.crt", "rb").read())
key, iv = os.urandom(32), os.urandom(16)
pad = 16 - (len(body) % 16)
encryptor = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
ciphertext = iv + encryptor.update(body + bytes([pad]) * pad) + encryptor.finalize()
wrapped = sp_cert.public_key().encrypt(key, padding.OAEP(mgf=padding.MGF1(hashes.SHA1()),
                                                          algorithm=hashes.SHA1(), label=None))
encrypted = ('<xenc:EncryptedData xmlns:xenc="http://www.w3.org/2001/04/xmlenc#" Type="http://www.w3.org/2001/04/xmlenc#Element">'
  '<xenc:EncryptionMethod Algorithm="http://www.w3.org/2001/04/xmlenc#aes256-cbc"/>'
  '<ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><xenc:EncryptedKey>'
  '<xenc:EncryptionMethod Algorithm="http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p"/>'
  f'<xenc:CipherData><xenc:CipherValue>{b64(wrapped)}</xenc:CipherValue></xenc:CipherData>'
  f'</xenc:EncryptedKey></ds:KeyInfo><xenc:CipherData><xenc:CipherValue>{b64(ciphertext)}'
  '</xenc:CipherValue></xenc:CipherData></xenc:EncryptedData>')
rid = "_" + str(uuid.uuid4())
response = (f'<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"'
  f' ID="{rid}" Version="2.0" IssueInstant="{stamp(now)}" Destination="{acs}" InResponseTo="{request_id}">'
  f'<saml:Issuer>{ENTITY}</saml:Issuer>'
  f'<saml:EncryptedAssertion>{encrypted}</saml:EncryptedAssertion>'
  '<samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status></samlp:Response>')
# The envelope has to be signed too: with an encrypted assertion the library cannot see an assertion
# signature before it decrypts, so a policy that requires one refuses an unsigned envelope.
envelope_sig = ('<ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:SignedInfo>'
  '<ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>'
  '<ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/>'
  f'<ds:Reference URI="#{rid}"><ds:Transforms>'
  '<ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/>'
  '<ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/></ds:Transforms>'
  '<ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><ds:DigestValue/></ds:Reference>'
  '</ds:SignedInfo><ds:SignatureValue/><ds:KeyInfo><ds:X509Data><ds:X509Certificate/></ds:X509Data></ds:KeyInfo></ds:Signature>')
marker = "<samlp:Status>"
signed_response = response.replace(marker, envelope_sig + marker)
open(W + "/resp.xml", "w").write(signed_response)
envelope = subprocess.run(["xmlsec1", "--sign", "--privkey-pem", W + "/idp.key," + W + "/idp.crt",
                           "--id-attr:ID", "Response", "--output", W + "/resp_signed.xml", W + "/resp.xml"],
                          capture_output=True, text=True)
okay.append("the response envelope is signed") if envelope.returncode == 0 else bad.append("envelope sign failed")

payload = base64.b64encode(open(W + "/resp_signed.xml", "rb").read()).decode()
post = subprocess.run(["curl", "-s", "-o", W + "/out.html", "-D", "-", "-m", "20", "-X", "POST", acs,
                       "-H", "content-type: application/x-www-form-urlencoded",
                       "--data-urlencode", "SAMLResponse=" + payload, "--data-urlencode", "RelayState=" + relay],
                      capture_output=True, text=True).stdout
status = post.splitlines()[0] if post else ""
target = next((l.split(": ", 1)[1].strip() for l in post.splitlines() if l.lower().startswith("location:")), "")
if "302" in status and "code=" in target:
    okay.append("the encrypted assertion is decrypted and exchanged for a code")
else:
    bad.append("ACS -> " + status + " " + open(W + "/out.html").read()[:160])

# --- the negative: an assertion encrypted to a key the SP does not hold -----------------------
# A fresh flow, because the first one has already been consumed.
iid2 = re.search(r"interaction=([^&]+)", location([authz])).group(1)
sso2 = location([A + "/t/demo/sso/" + CONNECTOR + "/authorize?interaction=" + iid2])
query2 = urllib.parse.parse_qs(urllib.parse.urlparse(sso2).query)
request2 = zlib.decompress(base64.b64decode(query2["SAMLRequest"][0]), -15).decode()
relay2 = query2["RelayState"][0]
request_id2 = re.search(r'ID="([^"]+)"', request2).group(1)
acs2 = re.search(r'AssertionConsumerServiceURL="([^"]+)"', request2).group(1)

wrong_cert = cx509.load_pem_x509_certificate(open(W + "/wrong.crt", "rb").read())
key2, iv2 = os.urandom(32), os.urandom(16)
pad2 = 16 - (len(body) % 16)
enc2 = Cipher(algorithms.AES(key2), modes.CBC(iv2)).encryptor()
ct2 = iv2 + enc2.update(body + bytes([pad2]) * pad2) + enc2.finalize()
wrapped2 = wrong_cert.public_key().encrypt(key2, padding.OAEP(mgf=padding.MGF1(hashes.SHA1()),
                                                             algorithm=hashes.SHA1(), label=None))
encrypted2 = ('<xenc:EncryptedData xmlns:xenc="http://www.w3.org/2001/04/xmlenc#" Type="http://www.w3.org/2001/04/xmlenc#Element">'
  '<xenc:EncryptionMethod Algorithm="http://www.w3.org/2001/04/xmlenc#aes256-cbc"/>'
  '<ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><xenc:EncryptedKey>'
  '<xenc:EncryptionMethod Algorithm="http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p"/>'
  f'<xenc:CipherData><xenc:CipherValue>{b64(wrapped2)}</xenc:CipherValue></xenc:CipherData>'
  f'</xenc:EncryptedKey></ds:KeyInfo><xenc:CipherData><xenc:CipherValue>{b64(ct2)}'
  '</xenc:CipherValue></xenc:CipherData></xenc:EncryptedData>')
rid2 = "_" + str(uuid.uuid4())
response2 = (f'<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"'
  f' ID="{rid2}" Version="2.0" IssueInstant="{stamp(now)}" Destination="{acs2}" InResponseTo="{request_id2}">'
  f'<saml:Issuer>{ENTITY}</saml:Issuer>'
  f'<saml:EncryptedAssertion>{encrypted2}</saml:EncryptedAssertion>'
  '<samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status></samlp:Response>')
env2 = ('<ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:SignedInfo>'
  '<ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>'
  '<ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/>'
  f'<ds:Reference URI="#{rid2}"><ds:Transforms>'
  '<ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/>'
  '<ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/></ds:Transforms>'
  '<ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><ds:DigestValue/></ds:Reference>'
  '</ds:SignedInfo><ds:SignatureValue/><ds:KeyInfo><ds:X509Data><ds:X509Certificate/></ds:X509Data></ds:KeyInfo></ds:Signature>')
open(W + "/resp2.xml", "w").write(response2.replace(marker, env2 + marker))
subprocess.run(["xmlsec1", "--sign", "--privkey-pem", W + "/idp.key," + W + "/idp.crt",
                "--id-attr:ID", "Response", "--output", W + "/resp2_signed.xml", W + "/resp2.xml"],
               capture_output=True, text=True)
payload2 = base64.b64encode(open(W + "/resp2_signed.xml", "rb").read()).decode()
post2 = subprocess.run(["curl", "-s", "-o", W + "/out2.html", "-D", "-", "-m", "20", "-X", "POST", acs2,
                        "-H", "content-type: application/x-www-form-urlencoded",
                        "--data-urlencode", "SAMLResponse=" + payload2, "--data-urlencode", "RelayState=" + relay2],
                       capture_output=True, text=True).stdout
status2 = post2.splitlines()[0] if post2 else ""
target2 = next((l.split(": ", 1)[1].strip() for l in post2.splitlines() if l.lower().startswith("location:")), "")
if "code=" in target2:
    bad.append("an assertion encrypted to another key was accepted")
else:
    okay.append("an assertion encrypted to a key the SP does not hold is refused")

for line in okay:
    print("PASS " + line)
for line in bad:
    print("FAIL " + line)
PY
)
echo "$INNER" | grep -vE '^(EMAIL=|CONNECTOR_CREATED=)' | sed '/^$/d'
CONNECTOR_CREATED=$(echo "$INNER" | sed -n 's/^CONNECTOR_CREATED=//p')
pass=$((pass + $(echo "$INNER" | grep -c '^PASS ' || true)))
fail=$((fail + $(echo "$INNER" | grep -c '^FAIL ' || true)))

# The JIT account is the second half of the proof: the assertion was not merely parsed.
ACC=$(echo "$INNER" | sed -n 's/^EMAIL=//p')
EMAIL_HIT=$(echo "$INNER" | sed -n 's/^EMAIL=//p')
FOUND=$(curl -s -H "authorization: Bearer $AT" "$B/v1/accounts?query=$EMAIL_HIT" | grep -o 'acc_[A-Za-z0-9]*' | head -1)
[ -n "$FOUND" ] && ok "the encrypted assertion provisioned an account" || no "no account for $EMAIL_HIT"

curl -s -o /dev/null -X PATCH "$B/v1/sign-in-experience" -H "authorization: Bearer $AT" \
  -H "content-type: application/json" -d '{"single_sign_on_enabled":false}'

echo "PASS=$pass FAIL=$fail"
[ "$fail" -eq 0 ]
