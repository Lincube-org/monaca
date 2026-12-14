# ADR-0001: Rust vs. Bun Security Boundary & Zero-I/O `napi-rs` Facade

- **Status:** Accepted
- **Date:** 2026-11-27
- **Deciders:** Monaca Architecture (`docs/architecture.md §1–2, §4, §6`)

## Context
Monaca combines performance- and security-critical identity protocols (OIDC/OAuth 2.1, SAML SP, Argon2id, ES256 signing, AES-256-GCM envelope encryption, audit hash chains) with an extensible JavaScript/TypeScript ecosystem (Hono gateway, BFF, `@monaca/mcp`, `@monaca/sdk`, Vue 3 console and hosted auth UI). Splitting responsibilities ad hoc risks duplicating secret material, introducing inconsistent policy decisions, or running two competing database connection pools inside the gateway.

## Decision
1. **Rust owns all security-critical primitives and system-of-record writes:**
   - Credential issuance/verification, key/KEK/DEK handling (`monaca-crypto`), OIDC/OAuth/SAML/Agent protocol state machines (`monaca-oidc`, `monaca-agent`, `monaca-server`), Cedar evaluation (`monaca-policy`), JCS+SHA-256 audit hash chains (`monaca-audit`), and all writes to core identity tables (`monaca-store`) live exclusively in Rust (`crates/*`), with `unsafe_code = "forbid"` at workspace level.
2. **Bun owns edge composition, BFF, SDK, MCP guard, and hosted UIs:**
   - `apps/gateway` (Hono on Bun), `packages/kernel`, `packages/mcp`, `packages/sdk`, `packages/ui`, `apps/console`, and `apps/auth-ui` handle BFF session cookies (keeping OAuth tokens server-side), module hosting, SDK ergonomics, and frontend rendering.
   - Bun modules may write only to their own `mod_<name>_*` tables and must route core identity reads and audit appends through `monaca-server` APIs (`/v1/*` and `/internal/*`).
   - A narrow exception is the isolated-module capability signer in `apps/gateway`: it signs a 30-second Ed25519 assertion for the already-verified, audited MCP request. The matching public key is held by the worker, which has no database credential. The assertion binds the broker operation to a request hash, and shared PostgreSQL state makes the operation one-time across gateway instances. This signer holds no OIDC signing key or identity credential.
3. **`@monaca/core` (`monaca-core` + `monaca-napi`) is strictly zero-I/O:**
   - The `napi-rs` native module performs no database connections, no network calls, and spawns no `tokio` runtime.
   - Dynamic state (JWKS, revocation sets, Cedar policies/entities) is fetched by TypeScript (`apps/gateway/src/jwks.ts`) and pushed into in-process verifier/authorizer caches; `@monaca/mcp` fails closed (`503`) before initial JWKS sync.
4. **Rust-generated contracts:**
   - `spec/openapi.json` (`utoipa`), `packages/core/index.d.ts` (`napi-rs`), `spec/events/*.json` (`schemars`), and `packages/sdk/src/schema.gen.ts` are generated from Rust sources and drift-checked in CI (`rust.yml` `codegen`), never hand-written.

## Consequences
- **Positive:** Single authority for credentials, keys, and audit integrity; minimal native crash surface; no duplicate PostgreSQL connection pools in Bun; contracts cannot silently drift from Rust handlers.
- **Negative / Trade-offs:** Cross-boundary features require coordinated CI codegen (`bun run fetch:native` locally); local Windows development relies on GitHub Actions for Rust builds (`docs/architecture.md §9`).

## Code & Contract Anchors
- `docs/architecture.md` §1, §2, §4, §6
- `Cargo.toml` (`unsafe_code = "forbid"`)
- `crates/monaca-core/`, `crates/monaca-napi/`, `packages/core/index.js`
- `apps/gateway/src/{index.ts,bff.ts,jwks.ts}`
- `packages/mcp/src/guard.ts`
