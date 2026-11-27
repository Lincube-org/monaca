# ADR-0004: Database-Backed Zero-Delay Revocation & Key Rotation Strategy

- **Status:** Accepted
- **Date:** 2026-11-27
- **Deciders:** Monaca Architecture & Security Hardening (`docs/roadmap.md`, `docs/contracts/m0.md §10.7`)

## Context
In multi-instance deployments, caching security-critical state (tenant lifecycle state, access-token revocations, session validity, client secrets, signing key validity) in local process memory creates revocation lag windows during which suspended tenants, disabled accounts, or revoked tokens continue to be accepted. At the same time, cryptographic keys (both the master KEK and per-tenant ES256 signing keys) require clean, zero-downtime rotation procedures.

## Decision
1. **Zero-cache security-critical DB reads on `monaca-server`:**
   - Every `/v1/*` management call, `/oauth2/userinfo`, `/oauth2/token`, and custom-host gate queries PostgreSQL directly for tenant serving state (`TenantRow::serving`), `revoked_access_tokens` (`jti`), `account_liveness`, and active session/grant/agent-key validity (`crates/monaca-server/src/management.rs`, `domains.rs`).
   - Process-local caches are strictly bounded and limited to non-revocation acceleration where staleness is safe or bounded:
     - `domain_routes` (custom host routing map, explicitly overridden by `custom_host_gate` DB re-read per request),
     - `tenant` connection pools (LRU capped),
     - rate-limit buckets (bounded capacity), and
     - decoded signing key pairs (`SIGNING_CACHE_CAP = 256`).
2. **Short TTL + planned SSE revocation push for in-process `@monaca/mcp`:**
   - Delegated agent access tokens carry a fixed short TTL (`DELEGATED_TOKEN_TTL_SECS = 300` in `crates/monaca-agent/src/lib.rs`).
   - Grant revocation immediately blocks new token minting in `monaca-server`; cross-process instant invalidation of already-minted delegated tokens in `@monaca/core` (`Verifier`) is scheduled via `/internal/revocations/stream` SSE push (`R6-04`, M3).
3. **Envelope KEK Rotation (`MONACA_KEK_PREVIOUS` + `rewrap`):**
   - `EnvKeyProvider::from_hex_with_previous` seals all new ciphertexts under `MONACA_KEK` and falls back to `MONACA_KEK_PREVIOUS` on read (`crates/monaca-crypto/src/keys.rs`).
   - `monaca-server rewrap` (`crates/monaca-server/src/rewrap.rs`) re-encrypts all sealed rows (signing keys, social/SSO/delivery connectors, TOTP enrollments) with CAS concurrency safety so `MONACA_KEK_PREVIOUS` can be retired after completion (`docs/contracts/m0.md §10.7`).
4. **Tenant ES256 Signing Key (`kid`) Overlap Rotation (`R1-06`):**
   - `tenant.signing_keys` currently enforces one active key (`WHERE retired_at IS NULL`); planned Batch O (`R1-06`) introduces `active` vs. `retiring` states so JWKS publishes both the new `kid` and retiring `kid` during an overlap window before retirement.

## Consequences
- **Positive:** Zero-delay revocation on `/v1/*`, `/oauth2/token`, `/oauth2/userinfo`, and custom domains; safe, atomic KEK rotation already verified by `scripts/verify-kek-rotation.ts`.
- **Negative / Trade-offs:** Higher DB read rate per authenticated request (mitigated by connection pooling and measured via `scripts/bench/`); `@monaca/mcp` in-process verification has up to 300s token TTL exposure until `R6-04` SSE revocation streaming lands in M3.

## Code & Contract Anchors
- `crates/monaca-server/src/{management.rs,domains.rs,rewrap.rs,state.rs}`
- `crates/monaca-crypto/src/keys.rs`
- `crates/monaca-agent/src/lib.rs`
- `crates/monaca-store/migrations/{tenant.sql,tenant_2.sql}`
- `docs/contracts/m0.md` §10.7
- `docs/requirements.md` §2.3, §3 (`R1-06`, `R6-04`)
