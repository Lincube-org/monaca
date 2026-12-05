//! Signed audit chain checkpoints — R6-06, ADR 0014.
//!
//! A checkpoint is a statement about a range of one organization's audit chain: *as of
//! `through_seq`, the head hash was H*. It is signed as a compact JWS so that a third party —
//! who has the chain rows and nothing else — can confirm the chain was not rewritten, without being
//! handed the database.
//!
//! The signature reuses the JWS code rather than hand-rolling ES256 over a concatenated string: the
//! signing and verification paths are already exercised by every access token this server mints, and
//! a bespoke encoding would be a second thing to get wrong.

#![allow(dead_code)]

use monaca_crypto::{CryptoError, SigningKeyPair, verify_jws};
use serde_json::{Value, json};

/// The JWS `typ` that distinguishes a checkpoint from any other token this server signs.
pub const CHECKPOINT_TYP: &str = "monaca-audit-checkpoint+jws";

/// Lowercase hex, spelled out because the hash arrives as bytes and every verifier compares text.
fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

/// The claims a checkpoint signs. Nothing here is derived from the signature: a verifier that
/// changes one field must produce a different statement, or the signature proves nothing.
pub fn claims(from_seq: i64, through_seq: i64, head_hash: &[u8], issued_at: &str) -> Value {
    json!({
        "from_seq": from_seq,
        "through_seq": through_seq,
        "head_hash": hex(head_hash),
        "issued_at": issued_at,
        // A checkpoint must still verify in a decade, so it cannot carry a near-term expiry. The
        // JWS layer requires one anyway (`verify_inner` sets `validate_exp` and requires `exp`),
        // and there is no flag to opt out — so this is the maximum representable instant rather
        // than a lifetime. What actually guarantees the statement is the signed range and hash;
        // `exp` here is a formality the verifier's code demands.
        "exp": EXPIRY_NEVER,
    })
}

/// 9999-12-31T23:59:59Z — the JWS layer requires an `exp`; a checkpoint must not really expire.
pub const EXPIRY_NEVER: i64 = 253_402_300_799;

/// Sign a checkpoint with the org's checkpoint key.
pub fn sign(key: &SigningKeyPair, claims: &Value) -> Result<String, CryptoError> {
    key.sign(CHECKPOINT_TYP, claims)
}

/// Verify a checkpoint against the published keys and the facts the verifier already has.
///
/// Returns `false` — rather than an error — when the signature is valid but the statement does not
/// match what the verifier computed: that is a disagreement about the chain, not a broken token.
pub fn verify(jws: &str, jwks: &[Value], expected: &Value) -> Result<bool, CryptoError> {
    let signed = verify_jws(jws, jwks, CHECKPOINT_TYP)?;
    Ok(signed == *expected)
}

#[cfg(test)]
mod tests {
    use super::*;
    use monaca_types::KeyId;

    fn key() -> SigningKeyPair {
        SigningKeyPair::generate(KeyId::new()).expect("a key")
    }

    fn statement() -> Value {
        claims(1, 42, b"\x01\x02\x03", "2026-12-05T00:00:00Z")
    }

    #[test]
    fn a_checkpoint_outlives_the_service() {
        // If this ever becomes a near-term timestamp, an archived chain stops being verifiable.
        assert_eq!(statement()["exp"], json!(EXPIRY_NEVER));
    }

    #[test]
    fn a_checkpoint_verifies_against_its_key() {
        let key = key();
        let claims = statement();
        let jws = sign(&key, &claims).expect("a signature");
        let jwks = vec![key.public_jwk().clone()];
        assert!(verify(&jws, &jwks, &claims).expect("verification"));
    }

    #[test]
    fn a_changed_field_is_a_different_statement() {
        let key = key();
        let claims = statement();
        let jws = sign(&key, &claims).expect("a signature");
        let jwks = vec![key.public_jwk().clone()];
        let mut tampered = claims.clone();
        tampered["head_hash"] = json!("00");
        // The signature still verifies — it signs the *original* bytes — but the statement the
        // verifier computed no longer matches. Both halves matter: a verifier that only checked
        // "the JWS is valid" would accept any range it was handed.
        assert!(!verify(&jws, &jwks, &tampered).expect("verification"));
    }

    #[test]
    fn another_key_does_not_verify_it() {
        let signer = key();
        let claims = statement();
        let jws = sign(&signer, &claims).expect("a signature");
        let other = key();
        let jwks = vec![other.public_jwk().clone()];
        assert!(verify(&jws, &jwks, &claims).is_err());
    }

    #[test]
    fn the_head_hash_is_lowercase_hex() {
        assert_eq!(statement()["head_hash"], json!("010203"));
    }
}
