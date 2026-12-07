#!/usr/bin/env bash
#
# R1-07 / RFC 9101: a signed request object is verified before any of its claims are read.
#
#   bash scripts/probes/request-object.sh
#
# The ordering is the whole point. If the server read `redirect_uri` out of an unverified object,
# an attacker could send a code to a host they control — the classic signature-bypass shape. So the
# negative cases here are not decoration: one of them carries a *different* redirect URI in an
# unsigned object and asserts that the browser is never sent there.
set -uo pipefail

B="${MONACA_CONSOLE_URL:-https://logto.lincube.top}"
cd /opt/monaca || exit 1
set -a
. ./.env
set +a

OUT=$(python3 - "$B" "$MONACA_BOOTSTRAP_ADMIN_CLIENT_SECRET" "$MONACA_PUBLIC_BASE_URL" <<'PY'
import base64, json, os, re, subprocess, sys, time, uuid

B, SECRET, PUBLIC = sys.argv[1], sys.argv[2], sys.argv[3]
basic = base64.b64encode(('monaca-admin:' + SECRET).encode()).decode()
tok = subprocess.run(['curl','-s','-X','POST',B+'/t/demo/oauth2/token','-H','authorization: Basic '+basic,
    '-H','content-type: application/x-www-form-urlencoded','--data-urlencode','grant_type=client_credentials',
    '--data-urlencode','scope=monaca:admin','--data-urlencode','resource='+PUBLIC+'/v1'],
    capture_output=True, text=True).stdout
AT = re.search(r'eyJ[A-Za-z0-9._-]+', tok).group(0)

ok, bad = [], []
b64u = lambda b: base64.urlsafe_b64encode(b).decode().rstrip('=')

def curl(args, data=None):
    return subprocess.run(['curl','-s','-D','-','-o','/dev/null'] + args, capture_output=True, text=True, input=data)

def location(headers):
    return next((l.split(': ',1)[1].strip() for l in headers.splitlines() if l.lower().startswith('location:')), '')

discovery = subprocess.run(['curl','-s',B+'/t/demo/.well-known/openid-configuration'], capture_output=True, text=True).stdout
issuer = json.loads(discovery)['issuer']

subprocess.run(['openssl','ecparam','-name','prime256v1','-genkey','-noout','-out','/tmp/ro.key'], check=True)
subprocess.run(['openssl','ecparam','-name','prime256v1','-genkey','-noout','-out','/tmp/ro_other.key'], check=True)
spki = subprocess.run(['openssl','ec','-in','/tmp/ro.key','-pubout','-outform','DER'], capture_output=True).stdout
point = spki[-65:]
jwks = {'keys': [{'kty':'EC','crv':'P-256','x':b64u(point[1:33]),'y':b64u(point[33:]),'kid':'probe-key','use':'sig'}]}

client_id = 'ro-probe-' + uuid.uuid4().hex[:8]
redirect = 'https://probe.example/cb'
evil = 'https://attacker.example/cb'
body = json.dumps({'client_id': client_id, 'name': 'Request object probe', 'kind': 'public',
                    'redirect_uris': [redirect], 'scopes': ['openid','profile'], 'jwks': jwks})
open('/tmp/ro_client.json','w').write(body)
created_body = subprocess.run(['curl','-s','-o','-','-w','\n%{http_code}','-X','POST',B+'/v1/clients',
    '-H','authorization: Bearer '+AT,'-H','content-type: application/json','--data-binary','@/tmp/ro_client.json'],
    capture_output=True, text=True).stdout
parts = created_body.rsplit('\n', 1)
created_body, code = parts[0], parts[-1].strip()
if code != '201':
    print('FAIL could not create a client -> ' + code)
    sys.exit(0)
created = json.loads(open('/tmp/ro_out.json').read()) if False else json.loads(created_body)
# The JWKS is set by PATCH, against the typed id — the create body ignores it, which this probe
# found the hard way: without this step every negative case below passed for the wrong reason.
open('/tmp/ro_patch.json','w').write(json.dumps({'jwks': jwks}))
patch_code = subprocess.run(['curl','-s','-o','/dev/null','-w','%{http_code}','-X','PATCH',B+'/v1/clients/'+created['id'],
    '-H','authorization: Bearer '+AT,'-H','content-type: application/json','--data-binary','@/tmp/ro_patch.json'],
    capture_output=True, text=True).stdout
# The client view does not return the JWKS, so its presence can only be judged by behaviour: the
# positive case below verifies against it. A JWKS that was never stored would fail there, and every
# negative case after it would be passing for the wrong reason.
if patch_code == '200':
    ok.append('a client with a registered JWKS exists (PATCH accepted)')
else:
    print('FAIL could not register a JWKS on the client (PATCH ' + patch_code + ')')
    sys.exit(0)

def der_to_raw(der):
    # SEQUENCE { INTEGER r, INTEGER s } -> 32-byte big-endian each
    i = 2 if der[1] < 0x80 else 3 + (der[1] & 0x7f)
    def read_int(pos):
        assert der[pos] == 0x02
        length = der[pos+1]
        value = der[pos+2:pos+2+length]
        return value.lstrip(b'\x00').rjust(32, b'\x00'), pos + 2 + length
    r, pos = read_int(i)
    s, _ = read_int(pos)
    return r + s

def sign_jwt(claims, key_path='/tmp/ro.key', alg='ES256', kid='probe-key'):
    header = {'alg': alg, 'typ': 'JWT'}
    if kid:
        header['kid'] = kid
    signing_input = b64u(json.dumps(header).encode()) + '.' + b64u(json.dumps(claims).encode())
    if alg == 'none':
        return signing_input + '.'
    der = subprocess.run(['openssl','dgst','-sha256','-sign',key_path], input=signing_input.encode(), capture_output=True).stdout
    return signing_input + '.' + b64u(der_to_raw(der))

now = int(time.time())
base_claims = {'iss': client_id, 'aud': issuer, 'client_id': client_id, 'response_type': 'code',
               'redirect_uri': redirect, 'scope': 'openid profile', 'state': 's1',
               'exp': now + 300, 'iat': now, 'jti': uuid.uuid4().hex}

def authorize(jwt):
    query = 'client_id=' + client_id + '&request=' + jwt + '&state=s1'
    return curl([B + '/t/demo/oauth2/authorize?' + query])

# 1. A correctly signed object is honoured.
res = authorize(sign_jwt(base_claims))
heading = res.stdout.splitlines()[0] if res.stdout else ''
target = location(res.stdout)
# A 302 with a Location is the authorize endpoint taking the request forward — to the sign-in page
# for a browser with no session, or straight to the redirect URI when one exists. A rejected object
# answers 400, which is what every case below produces.
if '302' in heading and target and 'attacker.example' not in target:
    ok.append('a signed request object is accepted (302 to ' + target.split('?')[0] + ')')
else:
    bad.append('signed object -> ' + heading + ' location=' + (target or '(none)'))

# 2. Signed by a key the client did not register.
res = authorize(sign_jwt(base_claims, key_path='/tmp/ro_other.key'))
if '400' in (res.stdout.splitlines()[0] if res.stdout else ''):
    ok.append('an object signed by another key is refused (400)')
else:
    bad.append('wrong key -> ' + (res.stdout.splitlines()[0] if res.stdout else '?'))

# 3. Unsigned, and naming a redirect URI the client never registered.
evil_claims = dict(base_claims)
evil_claims['redirect_uri'] = evil
res = authorize(sign_jwt(evil_claims, alg='none', kid=None))
heading = res.stdout.splitlines()[0] if res.stdout else ''
target = location(res.stdout)
if 'attacker.example' in target:
    bad.append('an unverified object named the redirect URI (signature bypass)')
elif '302' in heading:
    bad.append('an unsigned object was accepted: ' + heading)
else:
    ok.append('an unsigned object is refused and its redirect URI is never used')

# 4. Correctly signed, but claiming to be a different client.
other = dict(base_claims)
other['iss'] = 'somebody-else'
res = authorize(sign_jwt(other))
if '400' in (res.stdout.splitlines()[0] if res.stdout else ''):
    ok.append('an object whose iss is not the client id is refused (400)')
else:
    bad.append('wrong iss -> ' + (res.stdout.splitlines()[0] if res.stdout else '?'))

subprocess.run(['curl','-s','-o','/dev/null','-X','DELETE',B+'/v1/clients/'+created['id'],
                '-H','authorization: Bearer '+AT])

for line in ok: print('PASS ' + line)
for line in bad: print('FAIL ' + line)
PY
)

echo "$OUT"
pass=$(echo "$OUT" | grep -c "^PASS " || true)
fail=$(echo "$OUT" | grep -c "^FAIL " || true)
echo "PASS=$pass FAIL=$fail"
[ "$fail" -eq 0 ]