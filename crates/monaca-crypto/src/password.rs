//! argon2id password hashing and the breached-password check — §2.2, §5.6
//! `credentials.secret_enc`, R2-05.
//!
//! Hashing is CPU- and memory-bound by design, so every call runs on `spawn_blocking` behind a
//! process-wide semaphore capped by `MONACA_ARGON2_MAX_CONCURRENCY`. Without the cap, a burst of
//! sign-ins would exhaust the blocking pool and stall the whole runtime.

use std::sync::OnceLock;

use argon2::password_hash::PasswordHasher as _;
use argon2::password_hash::PasswordVerifier as _;
use argon2::{Algorithm, Argon2, Params, Version};
use sha2::{Digest, Sha256};
use tokio::sync::Semaphore;

use crate::CryptoError;

/// The compiled-in table of breached passwords, one lowercase hex SHA-256 per line.
///
/// A **local** table, not a network HIBP lookup, and the reason is not laziness. A sign-up, a
/// password reset and an administrative password set all run this check *in the request path*.
/// Calling a third party there would make an outage at that third party a sign-up outage here, add
/// a round trip's latency to every password change, and — with k-anonymity — still send the first
/// five characters of the password's hash to somebody else. A local table trades completeness for
/// those properties, and completeness is the one the requirement can live without: it asks that a
/// password *known to be breached* be refused, and the passwords that appear in every dump are
/// exactly the ones in this file.
///
/// Only digests are stored, never a plaintext, so the table itself reveals nothing beyond what is
/// already public. The check is a hash of the candidate against a sorted list, which is why an
/// attacker learns only "refused", never "and here is the entry".
const BREACHED_SHA256: &str = include_str!("../../../spec/breached-passwords.sha256");

/// The breached-password digests, sorted, parsed once.
fn breached_digests() -> &'static [&'static str] {
    static DIGESTS: OnceLock<Vec<&'static str>> = OnceLock::new();
    DIGESTS.get_or_init(|| {
        let mut digests: Vec<&'static str> = BREACHED_SHA256
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty())
            .collect();
        // The file is committed sorted; sorting again here means a hand-edit that forgets to keep
        // it ordered still produces a correct lookup rather than silently missing entries.
        digests.sort_unstable();
        digests
    })
}

/// Lowercase hex SHA-256 of a password, the form the table is keyed by.
fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(digest.len() * 2);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// Whether a password appears in the breached table.
///
/// This is a *blocklist* check, deliberately separate from the strength rules in the server: a
/// password can be long and complex and still be in every breach dump (`P@ssw0rd123!` is here), and
/// a password can be weak-but-unique. Both rules must pass.
///
/// Not constant-time, and it does not need to be: the input is the password the user is *choosing*,
/// not a secret being compared against a stored credential, and the timing of a hash lookup leaks
/// nothing an attacker cannot already compute locally against the same public table.
pub fn is_breached_password(password: &str) -> bool {
    let digest = sha256_hex(password.as_bytes());
    breached_digests().binary_search(&digest.as_str()).is_ok()
}

/// How many entries the table holds. Exposed so a deployment can report what it is checking against
/// and a test can assert the table is not empty.
pub fn breached_table_size() -> usize {
    breached_digests().len()
}

/// The argon2id parameters — §2.2.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Argon2Params {
    /// Memory cost in KiB (`MONACA_ARGON2_MEMORY_KIB`, default 19456).
    pub memory_kib: u32,
    /// Iterations (`MONACA_ARGON2_ITERATIONS`, default 2).
    pub iterations: u32,
    /// Parallelism (`MONACA_ARGON2_PARALLELISM`, default 1).
    pub parallelism: u32,
}

/// Minimum password-hashing cost accepted from deployment configuration. These are the OWASP
/// baseline values used by the built-in defaults. Test callers may still construct a cheaper
/// `Argon2Params` directly, but environment configuration cannot silently turn production into a
/// fast password oracle.
const MIN_MEMORY_KIB: u32 = 19_456;
const MIN_ITERATIONS: u32 = 2;
const MIN_PARALLELISM: u32 = 1;

impl Default for Argon2Params {
    fn default() -> Self {
        Self {
            memory_kib: 19_456,
            iterations: 2,
            parallelism: 1,
        }
    }
}

impl Argon2Params {
    /// Read the three parameters from the environment, falling back to the defaults.
    pub fn from_env() -> Self {
        let default = Self::default();
        Self {
            memory_kib: env_u32("MONACA_ARGON2_MEMORY_KIB")
                .unwrap_or(default.memory_kib),
            iterations: env_u32("MONACA_ARGON2_ITERATIONS").unwrap_or(default.iterations),
            parallelism: env_u32("MONACA_ARGON2_PARALLELISM")
                .unwrap_or(default.parallelism),
        }
        .enforce_minimum_cost()
    }

    fn enforce_minimum_cost(self) -> Self {
        Self {
            memory_kib: self.memory_kib.max(MIN_MEMORY_KIB),
            iterations: self.iterations.max(MIN_ITERATIONS),
            parallelism: self.parallelism.max(MIN_PARALLELISM),
        }
    }

    fn to_argon2(self) -> Result<Argon2<'static>, CryptoError> {
        let params = Params::new(self.memory_kib, self.iterations, self.parallelism, None)
            .map_err(|_| CryptoError::Hashing)?;
        Ok(Argon2::new(Algorithm::Argon2id, Version::V0x13, params))
    }
}

fn env_u32(name: &str) -> Option<u32> {
    std::env::var(name).ok()?.trim().parse().ok()
}

/// The process-wide concurrency cap — §2.2 `MONACA_ARGON2_MAX_CONCURRENCY`.
fn semaphore() -> &'static Semaphore {
    static SEM: OnceLock<Semaphore> = OnceLock::new();
    SEM.get_or_init(|| {
        let permits = env_u32("MONACA_ARGON2_MAX_CONCURRENCY")
            .filter(|permits| *permits > 0)
            .unwrap_or(4);
        Semaphore::new(permits as usize)
    })
}

/// Hash a password into an argon2id PHC string.
pub async fn hash_password(password: String, params: Argon2Params) -> Result<String, CryptoError> {
    let permit = semaphore()
        .acquire()
        .await
        .map_err(|_| CryptoError::Hashing)?;
    let joined = tokio::task::spawn_blocking(move || {
        let argon2 = params.to_argon2()?;
        let hash = argon2
            .hash_password(password.as_bytes())
            .map_err(|_| CryptoError::Hashing)?;
        Ok::<_, CryptoError>(hash.to_string())
    })
    .await
    .map_err(|_| CryptoError::Hashing)?;
    drop(permit);
    joined
}

/// Verify a password against a stored PHC string.
///
/// A malformed hash is [`CryptoError::Hashing`] (a data problem); a well-formed hash that does not
/// match is [`CryptoError::PasswordMismatch`] (a credential problem). Callers must report both to
/// the user as the same failure — §6.1 requires an unknown email and a wrong password to be
/// indistinguishable.
pub async fn verify_password(
    password: String,
    phc: String,
    params: Argon2Params,
) -> Result<(), CryptoError> {
    let permit = semaphore()
        .acquire()
        .await
        .map_err(|_| CryptoError::Hashing)?;
    let joined = tokio::task::spawn_blocking(move || {
        let argon2 = params.to_argon2()?;
        argon2
            .verify_password(password.as_bytes(), phc.as_str())
            .map_err(|_| CryptoError::PasswordMismatch)
    })
    .await
    .map_err(|_| CryptoError::Hashing)?;
    drop(permit);
    joined
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The test parameters are cheap on purpose; production reads §2.2's values.
    fn params() -> Argon2Params {
        Argon2Params {
            memory_kib: 8,
            iterations: 1,
            parallelism: 1,
        }
    }

    #[tokio::test]
    async fn a_password_round_trips() {
        let phc = hash_password("correct horse".into(), params())
            .await
            .expect("hashes");
        assert!(phc.starts_with("$argon2id$"));
        verify_password("correct horse".into(), phc, params())
            .await
            .expect("verifies");
    }

    #[tokio::test]
    async fn a_wrong_password_is_a_mismatch() {
        let phc = hash_password("correct horse".into(), params())
            .await
            .expect("hashes");
        assert_eq!(
            verify_password("wrong".into(), phc, params()).await,
            Err(CryptoError::PasswordMismatch)
        );
    }

    #[tokio::test]
    async fn two_hashes_of_the_same_password_differ() {
        let first = hash_password("same".into(), params())
            .await
            .expect("hashes");
        let second = hash_password("same".into(), params())
            .await
            .expect("hashes");
        assert_ne!(first, second, "a fresh salt per hash is the point");
    }

    #[tokio::test]
    async fn the_defaults_match_the_contract() {
        let params = Argon2Params::default();
        assert_eq!(params.memory_kib, 19_456);
        assert_eq!(params.iterations, 2);
        assert_eq!(params.parallelism, 1);
    }

    #[test]
    fn environment_cost_cannot_fall_below_the_default_floor() {
        assert_eq!(
            Argon2Params {
                memory_kib: 8,
                iterations: 1,
                parallelism: 0,
            }
            .enforce_minimum_cost(),
            Argon2Params::default()
        );
        assert_eq!(
            Argon2Params {
                memory_kib: 32_768,
                iterations: 3,
                parallelism: 2,
            }
            .enforce_minimum_cost(),
            Argon2Params {
                memory_kib: 32_768,
                iterations: 3,
                parallelism: 2,
            }
        );
    }

    #[test]
    fn the_table_is_populated_and_every_line_is_a_sha256() {
        assert!(
            breached_table_size() > 100,
            "the breached table must carry a real corpus, got {}",
            breached_table_size()
        );
        for line in BREACHED_SHA256
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
        {
            assert_eq!(line.len(), 64, "not a sha256 hex: {line}");
            assert!(
                line.bytes()
                    .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()),
                "not lowercase hex: {line}"
            );
        }
    }

    #[test]
    fn common_breached_passwords_are_caught() {
        for password in [
            "password", "123456", "qwerty", "letmein", "iloveyou", "monkey",
        ] {
            assert!(
                is_breached_password(password),
                "{password} should be breached"
            );
        }
    }

    #[test]
    fn case_and_padding_are_not_forgiven() {
        // The digest is of the exact bytes: "Password" is a different string from "password".
        // Only exact matches are caught, which is the correct reading of a blocklist.
        assert!(is_breached_password("password"));
        assert!(!is_breached_password("password "));
    }

    #[test]
    fn a_long_unique_passphrase_is_not_in_the_table() {
        // A passphrase that is not in any common dump must pass — otherwise the check would punish
        // exactly the passwords the guidance recommends.
        assert!(!is_breached_password(
            "correct-horse-battery-staple-9f3a1c7e"
        ));
    }

    #[test]
    fn the_lookup_finds_the_last_entry_too() {
        // Guards the sort: a binary search over an unsorted list silently misses entries.
        let last = BREACHED_SHA256
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .max()
            .expect("non-empty");
        assert!(breached_digests().binary_search(&last).is_ok());
    }
}
