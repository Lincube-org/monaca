//! Deterministic fingerprints — values that must be *looked up*, not merely verified.
//!
//! A salted password hash cannot answer "which row does this token belong to": the salt makes the
//! same input produce a different string every time. Anything stored as a lookup key (a one-time
//! invitation token, a certificate pin) therefore needs a bare digest, and this is the one place
//! that computes it so the format cannot drift between the writer and the reader.

use sha2::{Digest, Sha256};

/// Lowercase hex SHA-256 of `bytes`.
///
/// Hex rather than base64url because the same value also arrives from proxies and administrators
/// as text (`x-client-cert-sha256`), where case-insensitive comparison is the norm.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(out, "{byte:02x}");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_matches_the_known_vector() {
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn the_digest_is_lowercase_hex_and_64_characters() {
        let digest = sha256_hex(b"monaca");
        assert_eq!(digest.len(), 64);
        assert!(
            digest
                .chars()
                .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
        );
    }
}
