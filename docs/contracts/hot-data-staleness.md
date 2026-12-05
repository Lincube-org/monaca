# Hot-data staleness contract — R12-06

Every number here is a **bound on staleness**, not a performance target. The question a reader
should be able to answer from this table is: *if instance A writes, how long can instance B keep
acting on the old value?*

| datum | max staleness | mechanism | why this bound |
|---|---|---|---|
| account state (disabled/deleted) | **0** | `account_liveness` on every management request | A disabled account must stop working everywhere at once, not eventually |
| session liveness (kicked) | **0** | session row read per request | A kick that takes effect on one instance is not a kick |
| token `jti` revocation | **0** | `account_liveness` covers the `jti` | Same reason; revocation is the one thing an operator reaches for in an incident |
| client registration | **0** | `client_by_id` / `client_by_client_id` per request | A deleted client must not mint another token |
| tenant state (suspended/archived) | **0** | `tenant_by_id` per management request | Suspension is an incident control |
| rate-limit configuration | 64s | `rate_limit::config_ttl_secs` | A wrong limit costs a few throttled requests, not a security decision |
| custom-domain → tenant routing | 5s | `MONACA_DOMAIN_CACHE_REFRESH_SECS` (default 5) | Host routing is on the request path; a stale binding sends traffic to the previous tenant for at most one refresh interval, and the previous map is kept until the new one is complete |
| Google JWKS | 3600s | `GOOGLE_JWKS_TTL_SECS`, with forced refresh on an unknown `kid` | Provider keys rotate on the provider's schedule; the unknown-`kid` path is what makes rotation immediate |
| tenant JWT signing keys | 0 | `signing_key` cache keyed by tenant id, invalidated on rotation | A rotated key must be usable immediately; the cache holds the *current* key, not a version |

## What this contract deliberately does not claim

- **No cross-instance invalidation channel.** There is no pub/sub, no cache server, no TTL broadcast.
  The rows marked `0` are `0` because they are *not cached*: every request reads the row. That is
  a semantic decision (roadmap batch D), and it is the reason revocation cannot be stale.
- **The caches that do exist are bounded, not coordinated.** A second instance learns a new
  domain or a new rate limit by re-reading after its own TTL. If two instances disagree, they
  disagree for less than their TTL, and the TTLs above are the entire disagreement window.

## Measurement

The claim that revocation has zero staleness is testable with two instances sharing one database:

1. Instance A and instance B both serve `/v1` against the same tenant database.
2. A token is minted, then the session behind it is revoked through A.
3. The same token is presented to B. It must be refused **on the first attempt**, not after a TTL.

That is the case that matters: an operator revoking a session expects it gone everywhere, and a
design that only converges after a cache expiry would fail the operator even while passing every
single-instance test.
