# ADR 0012 — SAML SP signing keys for outgoing AuthnRequests

Status: **proposed** (R4-03, prerequisite for R4-04)

## Problem

The SP sends unsigned `AuthnRequest`s and refuses to create a connector whose IdP metadata says
`WantAuthnRequestsSigned=true` (`saml.rs:152`). Refusing is better than silently downgrading — the
connector would appear healthy and fail at the IdP — but it also means a class of real IdPs cannot
be connected at all.

Signing needs something the tenant does not have: an **RSA** key pair. The tenant's existing
signing key is `alg = 'ES256'` and is selected by that filter (`repo.rs:6699`); XMLDSig in
practice is RSA-SHA256, and every IdP an operator will meet verifies that and nothing else.

## Decision

**A separate table, a separate key type, a separate lifecycle.**

| piece | decision |
|---|---|
| storage | `tenant.saml_sp_keys (id, private_enc, cert_pem, created_at, retired_at)` |
| protection | `private_enc` sealed with the tenant DEK, like every other secret in this schema |
| algorithm | RSA-2048, `rsa-sha256`, one key per tenant, rotation by adding and retiring |
| publication | the certificate appears in the SP metadata and in the console |
| policy | sign when the IdP says `WantAuthnRequestsSigned=true`; otherwise **do not sign** |

### Why not reuse `signing_keys`

Because the two keys have opposite lifetimes. A JWT key is rotated on a schedule and old keys stay
verifiable for a bounded window; an SP signing key is rotated when an administrator has registered
the new certificate at the IdP, which is a human process of unknown duration, and an old key must
keep working until that is done. Sharing a table means sharing a rotation policy, and one of the two
users will get it wrong.

### Why not sign by default

Signing an `AuthnRequest` to an IdP that did not ask for it is harmless in theory and a support
incident in practice: some IdPs reject requests whose signature they cannot validate, and those are
precisely the IdPs that never asked for one. The default stays **unsigned**, matching today's
behaviour byte for byte, so this change cannot break a working connector.

## Verification plan

A mock IdP with `WantAuthnRequestsSigned=true` that validates the enveloped signature:

1. Connector creation succeeds where it is refused today.
2. The AuthnRequest carries a `<ds:Signature>` that verifies against the SP certificate, over the
   canonicalized request — **exclusive c14n**, which is what breaks first in every SAML
   implementation.
3. A tampered request fails verification at the mock IdP (the negative that proves the mock is
   actually checking).
4. An IdP that does **not** ask for a signature receives an unsigned request, unchanged from today.

Case 4 is the regression guard: this ADR adds a capability, it must not alter a single byte for
the connectors that already work.

## Out of scope

`R4-04` (encrypted assertions) needs **decryption** keys — a different direction and a different
lifecycle. It may reuse the table shape but not the rows.
## Amendment after checking the dependency graph

The first draft assumed the server would **generate** the RSA key. That is not possible here
without a new dependency: the workspace carries `p256` and `jsonwebtoken` but no RSA or X.509
generator, and adding one would require regenerating `Cargo.lock` — which this environment cannot
do, because it has no Rust toolchain. A change that cannot be built here is not a change.

**Therefore the key is operator-supplied, exactly like an agent's public key.**

| piece | amended decision |
|---|---|
| who generates | the operator, with `openssl` — the same tool they already need to register the certificate at the IdP |
| what the API accepts | a PKCS#8 private key (PEM) and its certificate (PEM) |
| what the server checks | the key is RSA, the certificate's public key matches it, and neither is expired |
| what the server stores | the private key sealed with the tenant DEK, the certificate as text |

This is not a lesser design. A SAML SP key is a **credential the operator must register elsewhere**
before it means anything; generating it inside the server would only move one file out of the
operator's hands and add a second way for the two sides to disagree about which key is live.

The verification plan above is unchanged — the mock IdP still has to validate the signature, and
case 4 (an IdP that does not ask for a signature gets an unsigned request) is still the regression
guard.

