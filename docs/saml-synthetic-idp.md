# A synthetic SAML IdP, for testing the SP end to end

R4-04 (encrypted assertions) cannot be verified without an IdP that actually signs — and the SP's
sign-in path has never been driven end to end at all, only unit-tested on XML fragments. This records
how far a synthetic IdP got, so the next attempt starts at the blocker rather than at the beginning.

**Status: a full SAML sign-in now works end to end against the deployment. Encryption is the next step.**

## What works (verified 2026-12-07 against the deployment)

1. **A synthetic IdP can be registered.** Generate a key pair and a self-signed certificate, write an
   `EntityDescriptor` with that certificate and a `SingleSignOnService`, and
   `POST /v1/saml-connectors` accepts it (201) and returns the `acs_url`, `sp_metadata_url` and SLO URL.
   Note: the metadata **must** declare the HTTP-Redirect binding; the POST binding alone is refused
   with *"the IdP metadata declares no SingleSignOnService with the HTTP-Redirect binding"*.

2. **The SP issues a correct AuthnRequest.** Start an interaction (`/t/demo/oauth2/authorize`),
   then `GET /t/demo/sso/{connector}/authorize?interaction={iid}` answers 302 to the IdP with
   `SAMLRequest` and `RelayState`. Deflating the request shows:

   ```xml
   <samlp:AuthnRequest ID="_470d4878-..." Version="2.0" IssueInstant="..."
       Destination="https://idp.probe.local/sso" ProtocolBinding="...:HTTP-POST"
       AssertionConsumerServiceURL="https://auth.lincube.top/t/demo/sso/probe-idp/acs">
     <saml:Issuer>https://auth.lincube.top/t/demo/sso/probe-idp/metadata</saml:Issuer>
     <samlp:NameIDPolicy Format="...emailAddress" AllowCreate="false"/>
   </samlp:AuthnRequest>
   ```

   That is the whole first half of SSO, and it had never been exercised.

3. **A signed assertion is accepted and a session is created.** Build the Response with the
   assertion the AuthnRequest asked for (audience = the SP entity id, `InResponseTo` = the request id,
   `Recipient` = the ACS, a five-minute window), **sign the Assertion itself**, and POST it:

   ```
   xmlsec1 --sign --privkey-pem idp.key,idp.crt --id-attr:ID Assertion \
           --output signed.xml response.xml
   ```

   The ACS answers **302 to `/bff/callback?code=…&state=…`** — a code, meaning the assertion validated
   and a session exists. The account `probe@probe.local` was **created on the spot** (JIT
   provisioning) at the moment of the POST, which is the behaviour the connector's
   `email_domains` is supposed to produce.

   Two details cost the most time:

   - **The Assertion must be signed, not the Response.** Signing the envelope answers
     `consumed assertion is not directly covered by a trusted XML signature` — a clear message, but
     only after a correct signature already existed.
   - **`--id-attr:ID Assertion`** is what lets xmlsec resolve `Reference URI="#{assertion-id}"`.
     Every other spelling tried (`samlp:Response`, the namespace URI form, `URI=""`) either failed to
     resolve the reference or produced a signature the SP refused.

## What is blocked

Producing a **signed** `Response` to POST to the ACS. Attempts and their failures:

| attempt | result |
|---|---|
| `xmlsec1 --sign --id-attr:ID urn:oasis:names:tc:SAML:2.0:protocol:Response` on a document with an empty `<ds:Signature/>` | `xmlSecDSigCtxProcessSignatureNode: xmlsec library function failed` |
| same with `--id-attr:ID Response`, `samlp:Response` | same |
| `pip3 install signxml` | no pip on the host; installing it fails against the Debian-managed interpreter |
| `python3 -m venv` | `error: uninstall-no-record-file` |

The likely fix is an explicit signature template — `SignatureMethod` plus a `Reference URI="#{response-id}"`
with the enveloped transform — rather than letting xmlsec infer it from an empty node. A second option
is a small Rust helper in the repository, which also gives CI the fixture for free.

4. **An encrypted assertion reaches the exact refusal R4-04 is about.** Two steps to get there:

   `PUT /v1/saml/sp-key` with a PKCS#8 key and its certificate registers the SP key pair (200). The
   SP metadata then advertises the certificate — before that it contains no `X509Certificate` at all,
   which is why encryption could not even be attempted.

   With the certificate in hand, the signed assertion is encrypted to it. `xmlsec1 --encrypt` needs an
   `EncryptedData` template inside the document and was not worth the fight; the structure is small
   enough to build directly with Python's `cryptography`:

   - AES-256-CBC over the serialized assertion, random key and IV (the IV is prefixed to the
     ciphertext, PKCS#7 padded);
   - the AES key RSA-OAEP wrapped with `rsa-oaep-mgf1p` (MGF1 with SHA-1), as XML Encryption names it;
   - both wrapped in `<xenc:EncryptedData Type="…:Element">` with an `EncryptedKey` in `KeyInfo`;
   - the result placed inside `<saml:EncryptedAssertion>` in a Response that has no plaintext sibling.

   Posted to the ACS, that answers **exactly** what R4-04 says it should:

   ```
   HTTP/2 400
   {"detail":"encrypted assertions are recognised but not yet accepted by this SP"}
   ```

   Note what this does and does not prove: the **shape** is recognised (the pre-scan accepted one
   encrypted assertion with no plaintext sibling), and the refusal fires **before** decryption. The
   decryption path itself has still never run.

## The opt-in exists now (R4-04, round 106)

`tenant_88.sql` adds `accept_encrypted_assertions` (default **false**), `POST /v1/saml-connectors`
takes it, and the ACS refuses only when the connector does not. Proven against the deployment with
the same encrypted fixture:

| connector | answer |
|---|---|
| created without the flag | `400 encrypted assertions are recognised but not yet accepted by this SP` |
| created with `accept_encrypted_assertions: true` | `400 the SAML message was rejected: signature missing where required` |

Two different answers from the same document mean **the gate is what changes behaviour** — the
opt-in connector gets past the refusal and on to validation. Signing the Response envelope as well
moves the second answer to `consumed assertion is not directly covered by a trusted XML signature`,
which is where the fixture, not the server, becomes the limitation: this hand-built
`EncryptedData` encrypts the *serialized* assertion, while the SP verifies the signature over the
**canonicalised** decrypted element.

## R4-04 is closed (2026-12-07)

The encrypted assertion is **accepted**, and it produces a session:

```
POST the encrypted assertion to the ACS
→ HTTP/2 302  https://logto.lincube.top/bff/callback?code=…&state=s1
→ account enc134@enc134.local provisioned just in time
```

Three things had to be true, and only the first was known when this document was first written:

1. **Our own gate** had to let the response through (`accept_encrypted_assertions` on the connector).
2. **The library had to be allowed to decrypt it.** risaml refuses a session key transported to a
   *software* RSA key by default — RUSTSEC-2023-0071's timing risk — and the capability is not even
   compiled in without the `crypto-legacy-rsa-decryption` cargo feature. Both are now enabled, and
   both are reached only for a connector whose operator opted in.
3. **The Response envelope had to be signed**, not only the assertion inside it. With an encrypted
   assertion the library cannot see an assertion signature until it decrypts, so a policy that
   requires one refuses an unsigned envelope before that point.

The reduction ADR 0013 records is still real: decryption happens inside the library, so the decrypted
bytes cannot be re-scanned here. What changed is that the trade-off is now a working feature behind a
per-connector switch instead of a refused request.

## What is left

1. Produce an encryption that survives canonicalisation. `xmlsec1` 1.2.41 from Debian could not be
   made to do it — the attempts are recorded below so nobody repeats them — so the realistic options
   are a Rust helper (the SP's own library has a C14N implementation) or a container image that
   ships working python-xmlsec bindings. Until then the positive case cannot be demonstrated.
2. When it is: the encrypted assertion must sign in on the opt-in connector and be refused on the
   default one, and both must live in `saml-signin.sh` alongside the plaintext case. That is the
   evidence R4-04 needs; the gate itself is already in place and verified.

### xmlsec1 attempts, and what each said

| invocation | result |
|---|---|
| `--encrypt --session-key aes-256-cbc --xml-data as.xml tpl.xml` | usage error: `--session-key` takes `<klass>-<bits>`, so `aes-256` |
| `--encrypt --session-key aes-256 --xml-data as.xml --output enc.xml tpl.xml` (template wrapped in `<Root>`) | wrote the template back with an **empty** `CipherData` (no encryption happened) |
| same, with `EncryptedData` as the document root | same, 257 bytes, no `CipherValue` |
| `--encrypt --node-name saml:Assertion ... combined.xml` | `encryption data not specified (use "--xml" or "--binary" options)` |
| `--encrypt ... --xml combined.xml` (the flag the error asks for) | usage error — the option is not accepted |
| `--encrypt --type elem` / `--type enc-elem` | usage error — this build has no `--type` |

The help text lists `--xml-data`/`--binary-data`; the error message asks for `--xml`/`--binary`;
neither combination encrypts. That is a mismatch in the packaged binary, not something a better
command line fixes.

### python-xmlsec in a container: closer, not there

`docker run --rm -v /tmp/sp:/w python:3.12-slim` installs `xmlsec 1.3.18` from a wheel without
building anything — this is the environment to use, since the host's pip is unusable. What was
learned about its API:

- `encrypted_data_create(node, method, type=..., ns=...)` **does not attach** the node it returns;
  `enc.getparent()` is `None` until you `node.append(enc)` yourself.
- `type` must be the URI string `http://www.w3.org/2001/04/xmlenc#Element`, not
  `xmlsec.EncryptionType.ELEMENT`.
- `encrypted_key_ensure_cipher_value` does not exist in 1.3.18, so the `EncryptedKey` template has to
  be completed some other way.
- With all of the above fixed, `ctx.encrypt_xml(enc, root)` still answers `xmlsec.Error: (1, 'failed to
  encrypt xml')` — a generic failure, almost certainly because the key manager cannot resolve a
  transport key: the `KeyInfo` carries no `X509Data`, and adding one by hand did not change the result.

**Next attempt should start there** — with a correct `X509Data` inside `EncryptedKey/KeyInfo`, or by
letting `xmlsec.template` build the key info instead of assembling it by hand.

### The fixture is now provably correct, and that moves the blocker

The earlier failures were confounded: the SP certificate had been regenerated between runs, so the
fixture was encrypted to a key the deployment no longer held. With one key pair used consistently:

1. **The construction round-trips.** Encrypt the signed assertion with `cryptography`, decrypt it with
   the matching private key: **byte-for-byte identical**, 3523 bytes. AES-256-CBC with a prefixed IV,
   PKCS#7 padding, RSA-OAEP-MGF1-SHA1 over the session key — all as XML Encryption names them.
2. **The SP still refuses it.** With the connector opted in and the Response unsigned:
   `signature missing where required`. With the Response signed as well:
   `consumed assertion is not directly covered by a trusted XML signature`.

So the remaining question is not "can a correct `EncryptedData` be produced" — it can — but **what
`risaml` requires of the signature once the assertion has been decrypted**: whether the assertion's own
signature must cover the decrypted element as re-parsed, whether the Response signature must reference
the `EncryptedAssertion`, or neither. That is a question for the library's documentation or source, and
it is where the next attempt should start.

The plaintext half is now a probe: `scripts/probes/saml-signin.sh` (3 checks — the IdP registers, the
assertion is accepted and a code issued, the account is provisioned just in time). It needs
`openssl` and `xmlsec1` and skips when either is missing, which is why it is not part of the deploy
sweep.

Its first run failed with *"the ACS answered without a redirect"* because the assertion's `Issuer`
said `https://{connector}.idp/metadata` while the registered entity id was `https://{domain}/metadata`.
The SP was right to refuse it; the probe was wrong about its own identity.

The SP already holds the decryption key (`saml.rs` builds `Credentials { decryption_key: Some(..) }`),
so step 2 needs no server change — only the fixture.
