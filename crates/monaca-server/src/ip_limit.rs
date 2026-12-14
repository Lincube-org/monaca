//! Shared per-IP request gates for authentication endpoints — `docs/contracts/m0.md` §6.2.
//!
//! The authoritative counter is in PostgreSQL so every server instance observes the same fixed
//! window. This type only holds the HMAC key and the pure address-bucketing seam; no request count
//! is retained in process memory.

use std::net::{IpAddr, Ipv6Addr};

use hmac::{Hmac, Mac};
use monaca_store::Store;
use sha2::Sha256;
use time::OffsetDateTime;

/// One fixed window.
pub const WINDOW: std::time::Duration = std::time::Duration::from_secs(60);
const DEV_KEY: &[u8] = b"monaca-auth-ip-rate-limit-dev-v1";
const HASH_DOMAIN: &[u8] = b"monaca-auth-ip-rate-v1\0";
type HmacSha256 = Hmac<Sha256>;

/// HMAC-backed IP bucket hasher. It has no authoritative rate-limit state.
#[derive(Clone)]
pub struct IpRateLimiter {
    key: Vec<u8>,
}

impl Default for IpRateLimiter {
    fn default() -> Self {
        Self {
            key: DEV_KEY.to_vec(),
        }
    }
}

impl IpRateLimiter {
    /// Build the hasher from the deployment key. Production must provide a key explicitly;
    /// development and CI use a stable non-secret default so local instances interoperate.
    pub fn from_env(environment: &str, production: bool) -> Result<Self, String> {
        match std::env::var("MONACA_IP_RATE_LIMIT_KEY") {
            Ok(key) if !key.is_empty() => Ok(Self {
                key: key.into_bytes(),
            }),
            Ok(_) if production => {
                Err("MONACA_IP_RATE_LIMIT_KEY must be set and non-empty in production".to_owned())
            }
            Err(_)
                if !production && matches!(environment, "dev" | "development" | "ci" | "test") =>
            {
                Ok(Self::default())
            }
            Err(_) => Err("MONACA_IP_RATE_LIMIT_KEY is required outside dev/ci".to_owned()),
            Ok(_) => Err("MONACA_IP_RATE_LIMIT_KEY is required outside dev/ci".to_owned()),
        }
    }

    /// Compute the non-reversible bucket digest for an address.
    pub fn bucket_hash(&self, ip: IpAddr) -> [u8; 32] {
        bucket_hash_with_key(&self.key, ip)
    }

    /// Count one request in the shared control-plane window and return `Retry-After` if limited.
    pub async fn hit(
        &self,
        store: &Store,
        ip: IpAddr,
        endpoint: &str,
        limit: u32,
        now: OffsetDateTime,
    ) -> Result<Option<u64>, monaca_store::StoreError> {
        let hash = self.bucket_hash(ip);
        store
            .auth_ip_rate_hit(&hash, endpoint, now, limit, WINDOW.as_secs() as u32)
            .await
    }
}

/// The bucket key for an address: IPv4 as-is, IPv6 truncated to its /64 network.
pub fn bucket_key(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(_) => ip,
        IpAddr::V6(v6) => {
            let mut octets = v6.octets();
            octets[8..].fill(0);
            IpAddr::V6(Ipv6Addr::from(octets))
        }
    }
}

/// HMAC-SHA256 the normalized bucket key. The raw address never leaves this function.
fn bucket_hash_with_key(key: &[u8], ip: IpAddr) -> [u8; 32] {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC accepts keys of every length");
    mac.update(HASH_DOMAIN);
    mac.update(bucket_key(ip).to_string().as_bytes());
    mac.finalize().into_bytes().into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ipv6_is_bucketed_by_its_64_bit_network() {
        let a: IpAddr = "2001:db8::1".parse().expect("ip");
        let b: IpAddr = "2001:db8::ffff".parse().expect("ip");
        let c: IpAddr = "2001:db8:1::1".parse().expect("ip");
        assert_eq!(bucket_key(a), bucket_key(b));
        assert_ne!(bucket_key(a), bucket_key(c));
    }

    #[test]
    fn hmac_hash_is_stable_but_does_not_store_the_address() {
        let key = b"unit-test-key";
        let ip: IpAddr = "203.0.113.7".parse().expect("ip");
        let first = bucket_hash_with_key(key, ip);
        assert_eq!(first, bucket_hash_with_key(key, ip));
        assert_ne!(
            first,
            bucket_hash_with_key(key, "203.0.113.8".parse().expect("ip"))
        );
        assert!(!hex::encode(first).contains("203.0.113.7"));
    }

    #[test]
    fn ipv6_addresses_in_one_prefix_hash_to_the_same_bucket() {
        let key = b"unit-test-key";
        let a: IpAddr = "2001:db8::1".parse().expect("ip");
        let b: IpAddr = "2001:db8::ffff".parse().expect("ip");
        assert_eq!(bucket_hash_with_key(key, a), bucket_hash_with_key(key, b));
    }
}
