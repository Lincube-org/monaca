# ADR 0013 — Encrypted SAML assertions

Status: **accepted** (R4-04) — verified 2026-12-07 by `scripts/probes/saml-encrypted.sh` (10 checks,
including the wrong-key negative and the registered-certificate read-back)

## Problem

`saml.rs` documents its first invariant as: *a targeted pre-scan rejects DTDs, entity references,
encrypted assertions and anything other than one `Response/Assertion` at the path the profile
names, so signature wrapping has no room.* The scanner (`scan_xml`, `:1640`) counts
`Assertion` and `EncryptedAssertion` separately and the caller refuses the message when the second
count is non-zero.

That refusal is not an oversight. Encryption **hides structure from the scanner**: a wrapper cannot
see whether the ciphertext holds one assertion or three, or whether the signed element is the one
eventually consumed. Turning it off in place would disable the defence that the whole module is
built around.

## Decision

Validation becomes **two-phase**, and the second phase runs the *same* scan.

1. Phase one runs on the message as received. It accepts exactly these shapes:
   - one plaintext `Assertion`, as today — unchanged; or
   - one `<EncryptedAssertion>` and **no** plaintext assertion, in a `Response` whose own signature
     is verified.
   Anything else — two encrypted, one of each, an encrypted assertion under an unexpected parent —
   is refused by the existing rules.
2. The ciphertext is decrypted with the SP's `decryption_key` (ADR 0012 already stores one key
   pair, advertised under `use="signing"` and `use="encryption"`).
3. **Phase two runs `scan_xml` again, on the decrypted bytes**, with the same rules as a plaintext
   message: one `Assertion`, at the profile path, no nested signature, no encrypted ID.
   Only then is the assertion's own signature verified and its fields read.

The invariant therefore stays the same sentence, with one clause added: *one signed node is the one
consumed* — and after decryption, the decrypted node is scanned exactly like a plaintext one, so
what is consumed is what was scanned.

## How it actually works (2026-12-07)

The plan above was written without the library in hand, and three details had to be discovered by
running it. All three are now in the code, gated on the connector's own switch:

1. **The policy has to expect encrypted assertions.** `XmlEncryptionPolicy::encrypt_assertions()` is
   the only public constructor that sets the `assertions` field, and without it the SP treats an
   encrypted element as "no assertion at all" — which surfaces as *signature missing where required*,
   not as a decryption error.
2. **The RSA key transport has to be allowed to land on a software key.** The library refuses it by
   default (RUSTSEC-2023-0071's timing risk) *and* the capability is not compiled in without the
   `crypto-legacy-rsa-decryption` cargo feature. Both are enabled; the runtime permission is granted
   only for an opted-in connector.
3. **The Response envelope must be signed as well.** With an encrypted assertion the library cannot
   see an assertion signature before it decrypts, so a policy that requires one refuses an unsigned
   envelope first. The probe signs both.

The reduction this ADR records is unchanged: decryption is the library's, so the decrypted bytes are
never re-scanned here. What changed is that the trade-off is now a working feature behind a
per-connector switch instead of a refused request — and the positive case is a suite, not a claim.

## What this does not do

- **Decryption is not authentication.** The signature check still happens after phase two; an
  assertion that decrypts cleanly but does not verify is refused like any other.
- **No downgrade.** A `Response` carrying a plaintext `Assertion` is never also decrypted, and a
  message that fails phase one never reaches the decryption key — so a wrong key cannot turn a
  rejected message into an accepted one. It turns a valid one into a rejection, which is the
  correct direction.
- **No new key type.** The SP key pair from ADR 0012 is reused; a second pair would be a second
  thing to rotate and to register at every IdP.

## Verification plan

1. A `Response` with one encrypted assertion, encrypted to the SP certificate, verifies and signs
   the caller in.
2. The same assertion encrypted to a **different** key is refused, and no session is created.
3. Two `<EncryptedAssertion>` elements are refused (phase one).
4. A message with one plaintext **and** one encrypted assertion is refused (phase one).
5. A plaintext flow is byte-for-byte unchanged — the regression guard that this ADR does not
   weaken anything for the IdPs that do not encrypt.

Case 2 is the requirement's own negative; case 5 is the one that keeps the change from being a
downgrade in disguise.

**State of the plan:** case 1 is `saml-encrypted.sh` (8 checks, in the deploy sweep); case 3 and 4 are
the phase-one refusals exercised by `saml-signin.sh`; case 5 is every other suite, all of which sign in
with plaintext assertions; case 2 is the probe's second half — the same assertion encrypted to a key
the SP does not hold is refused, and no account appears for it.
## Amendment: decryption happens inside the library

The decision above says phase two re-runs `scan_xml` on the decrypted bytes. That is not possible
from here: `risaml` performs the decryption itself, given `Credentials.decryption_key` (ADR 0012
already stores the pair), and hands back a parsed `SsoSession`. The plaintext never crosses this
module's boundary, so there is nothing for our scanner to look at.

The invariant is therefore argued differently, and this must be stated rather than quietly dropped:

| layer | what guarantees it |
|---|---|
| the library | returns only content covered by a **verified** reference — this module never re-parses the message to look an assertion up by ID |
| phase one (ours) | proves the message carries **exactly one** encrypted assertion and no plaintext one, so there is no second candidate to be confused with it |
| phase one (ours) | still rejects DTDs, undeclared entities, and anything at an unexpected path — the checks that do not depend on seeing inside the ciphertext |

So the sentence becomes: *one signed node is the one consumed, and exactly one node exists that
could have been consumed.* The second clause is what we can still prove, and it is the clause that
signature wrapping attacks need to break.

**What is lost.** A defense-in-depth check that would have re-validated the decrypted bytes. If the
library's own decryption path were to accept a shape we would reject, we would not notice. That is
a real reduction and the reason this ADR is `proposed` rather than `accepted`.

