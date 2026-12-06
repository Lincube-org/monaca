# A synthetic SAML IdP, for testing the SP end to end

R4-04 (encrypted assertions) cannot be verified without an IdP that actually signs — and the SP's
sign-in path has never been driven end to end at all, only unit-tested on XML fragments. This records
how far a synthetic IdP got, so the next attempt starts at the blocker rather than at the beginning.

**Status: the first half works. The second half is blocked on signing tooling.**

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

## What to do with it once signing works

1. Post the signed plaintext Response to the ACS and expect a session — that alone proves the SAML SP
   path, which no test covers today.
2. Wrap the same assertion in `<saml:EncryptedAssertion>` with the SP certificate and post again:
   today it must be refused with *"encrypted assertions are recognised but not yet accepted"*.
3. Only then is R4-04's acceptance change meaningful: flip the refusal, keep both cases in a probe, and
   the ledger row closes with a positive and a negative that both run.

The SP already holds the decryption key (`saml.rs` builds `Credentials { decryption_key: Some(..) }`),
so step 2 needs no server change — only the fixture.
