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

## What is blocked now

**Encrypting the assertion**, because the SP advertises no certificate to encrypt to: its metadata
(`GET /t/{tenant}/sso/{connector}/metadata`) contains no `X509Certificate` for a connector with no
registered key pair, and `WantAssertionsSigned` is already `true`. So the next step is to register an
SP key pair for the connector and confirm the certificate appears in the metadata; then:

1. Wrap the assertion in `<saml:EncryptedAssertion>` encrypted to that certificate and post it —
   today it must be refused with *"encrypted assertions are recognised but not yet accepted"*.
2. Only then is R4-04's acceptance change meaningful: flip the refusal, keep both cases in a probe, and
   the ledger row closes with a positive and a negative that both run.

The plaintext half is now a probe: `scripts/probes/saml-signin.sh` (3 checks — the IdP registers, the
assertion is accepted and a code issued, the account is provisioned just in time). It needs
`openssl` and `xmlsec1` and skips when either is missing, which is why it is not part of the deploy
sweep.

Its first run failed with *"the ACS answered without a redirect"* because the assertion's `Issuer`
said `https://{connector}.idp/metadata` while the registered entity id was `https://{domain}/metadata`.
The SP was right to refuse it; the probe was wrong about its own identity.

The SP already holds the decryption key (`saml.rs` builds `Credentials { decryption_key: Some(..) }`),
so step 2 needs no server change — only the fixture.
