# ADR 0013 — Encrypted SAML assertions

Status: **proposed** (R4-04)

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
