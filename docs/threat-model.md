# Monaca Threat Model (STRIDE)

**Status:** Baseline M0–M2-N (2026-11-27)
**Scope:** Full-stack Monaca platform — `monaca-server` (`crates/*`), `monaca-gateway` (`apps/gateway`), `@monaca/core` (`crates/monaca-core` + `monaca-napi`), `@monaca/mcp`, `@monaca/sdk`, `apps/auth-ui`, `apps/console`, and PostgreSQL (`monaca_control`, `mt_<short>`, `org_<short>`).

---

## 1. System Scope & Trust Boundaries

```text
  [Internet: Browsers / OIDC RPs / AI Agents / MCP Clients]
         │
         ▼  Boundary B1 (Untrusted HTTP, TLS terminated at edge/Nginx)
  ┌──────────────────────────────────────────────────────────────────┐
  │ monaca-gateway (Bun/Hono)                                        │
  │  ├─ /bff/*      (HttpOnly cookie ↔ server-side OAuth tokens)     │
  │  ├─ /mcp/demo   (@monaca/mcp resourceGuard + @monaca/core napi)  │
  │  ├─ /readyz     (forwarded to server) / /healthz                 │
  │  └─ dev proxy   (/t/*, /.well-known/*, /v1/* only when devProxy) │
  └──────┬─────────────────────────────┬─────────────────────────────┘
         │ Boundary B2a (Bearer JWT)   │ Boundary B2b (X-Monaca-Internal-Secret)
         ▼                             ▼
  ┌──────────────────────────────────────────────────────────────────┐
  │ monaca-server (Rust/axum)                                        │
  │  ├─ Protocol (/t/*, /.well-known/*): OIDC, SAML SP, Interaction  │
  │  ├─ Management (/v1/*): Admin API (read/write/full tiers)        │
  │  ├─ Internal (/internal/*): Never proxied by gateway             │
  │  └─ Health (/healthz, /readyz, /metrics)                         │
  └──────┬─────────────────────────────┬─────────────────────────────┘
         │ Boundary B3 (PostgreSQL)    │ Boundary B4 (Outbound HTTP/SMTP/DNS)
         ▼                             ▼
  [PostgreSQL: monaca_control,     [Social IdPs, SAML IdPs, CAPTCHA,
   mt_<short>, org_<short>,         Email/SMS providers, Webhooks,
   monaca_app NOINHERIT]            Google JWKS, DNS TXT]
```

### Trust Boundaries
- **B1 (Internet → Edge / Gateway / Public Protocol Surface):** All inputs are untrusted (headers, `X-Forwarded-For`, query parameters, OIDC/SAML payloads, MCP tool requests, browser cookies).
- **B2 (Gateway / Modules ↔ `monaca-server` + `@monaca/core`):**
  - B2a: `/bff/api/*` attaches server-held Bearer tokens to `/v1/*`; `@monaca/mcp` verifies Bearer JWTs locally via zero-I/O `@monaca/core` (`Verifier`).
  - B2b: `/internal/*` is protected by `InternalAuth` (`X-Monaca-Internal-Secret`, constant-time compared before body deserialization in `crates/monaca-server/src/internal.rs`) and is never exposed by gateway prefix proxies.
- **B3 (`monaca-server` ↔ PostgreSQL):** Physical DB per tenant (`mt_<short>`), schema + role per org (`org_<oshort>`, `t<tshort>_o<oshort>`), and least-privilege `monaca_app` login (`WITH INHERIT FALSE`, `SET LOCAL ROLE`).
- **B4 (`monaca-server` ↔ External Services):** Upstream OIDC/OAuth/SAML IdPs, CAPTCHA verification, SMTP/HTTP mail/SMS transports, outbound webhook receivers, and DNS TXT lookups.

---

## 2. High-Value Assets

| Asset | Storage / Location | Protection Mechanism |
|---|---|---|
| Master Key Encryption Key (`MONACA_KEK`) | Process env (future KMS/Vault `R11-04`) | 32-byte key; `MONACA_ENV=prod` refuses startup if unset or dev default; never logged |
| Tenant DEKs & Sealed Signing Private Keys | `tenant.signing_keys`, `tenant.sso_connectors`, `tenant.social_connectors`, `tenant.delivery_connectors`, `tenant.totp_enrollments` | HKDF-derived tenant DEK + AES-256-GCM 96-bit random nonce envelope (`crates/monaca-crypto/src/keys.rs`) |
| Account Passwords & Client/Webhook Secrets | `tenant.accounts`, `tenant.clients`, `tenant.webhooks` | Argon2id (`spawn_blocking` bounded); webhook secrets sealed at rest |
| Agent Private Keys | Held exclusively by agent runtime / downloaded from browser | Never stored or transmitted to `monaca-server` (`private_key_jwt` public JWK + RFC 7638 thumbprint only) |
| BFF Session Tokens & Browser Cookies | `apps/gateway/src/sessions.ts` + browser cookie | HttpOnly, `SameSite=Lax`, host-only, `Secure` on HTTPS; OAuth access/refresh tokens stay server-side |
| Audit Hash Chains | `tenant.audit_events` & `org_<short>.audit_events` | JCS (RFC 8785) + SHA-256 (`prev_hash \|\| jcs(event)`), `FOR UPDATE` chain head lock |
| Tenant / Org Metadata & Isolation Boundary | `monaca_control`, `mt_<short>`, `org_<short>` | `monaca_app` `NOINHERIT`, `SET LOCAL ROLE`, `quote_ident` |

---

## 3. STRIDE Analysis by Domain

### 3.1 OIDC / DCR / Device Flow / SAML SP

| Threat | Category | Vector / Risk | Existing Controls & Code Anchors | Gaps / Planned Controls |
|---|---|---|---|---|
| Authorization code interception | Spoofing / Info Disclosure | Public clients intercepting `code` on redirect | PKCE `S256` mandatory on `/t/{tenant}/oauth2/authorize` (`crates/monaca-server/src/protocol.rs`); exact string `redirect_uri` equality | — |
| Account email enumeration | Info Disclosure | `login_hint` or forgot-password probing | `login_hint` never checked against DB; forgot-password/sign-in responses uniform (`docs/contracts/m0.md §6.1`) | — |
| Google `id_token` algorithm confusion | Spoofing / Tampering | `alg=none` or HS256 with public RSA/EC key | Explicit header `alg` + `kid` lookup against cached Google JWKS (`crates/monaca-server/src/social.rs`) | — |
| SAML XML Signature Wrapping / XXE | Tampering / Info Disclosure | DTD entity expansion, dual assertions, `<Extensions>` or `<EncryptedAssertion>` wrapping | XML pre-scan (`crates/monaca-server/src/saml.rs`) rejects DTDs, multiple assertions, `Extensions`-nested assertions, `EncryptedAssertion` before `risaml` verification | AuthnRequest signing & encrypted assertions deliberately excluded (`ADR-0003`) |
| SAML response / assertion replay | Elevation / Spoofing | Replaying valid SAMLResponse or assertion ID | Single-use `RelayState`, `InResponseTo` check, `saml_assertions` conditional `UPDATE ... WHERE consumed_at IS NULL` (`tenant_55.sql`, `saml.rs`) | — |
| SAML role privilege escalation | Elevation | Compromised/misconfigured IdP asserting `monaca:admin` | Role mapper skips any role carrying `monaca:admin` (`saml.rs`) | — |
| Front-channel logout false expectation | Repudiation / Integrity | RP relies on `frontchannel_logout_supported: true` when no iframes are emitted | `R1-03` sets `frontchannel_logout_supported: false` and `frontchannel_logout_session_supported: false` (`crates/monaca-oidc/src/discovery.rs`) | Back-Channel Logout 1.0 planned (`R1-04`, M3) |
| DCR abuse / client sprawl (planned) | DoS / Spoofing | Unbounded dynamic client registration | — | `R1-01` (M2 Batch O): Initial Access Token policy + strict `redirect_uri` validation + client quotas |
| Device Flow polling abuse / user-code guessing (planned) | DoS / Spoofing | High-frequency polling or brute-forcing `user_code` | — | `R1-02` (M2 Batch O): `slow_down` enforcement, short `expires_in`, high-entropy `user_code`, rate limits |

### 3.2 AI Agent Delegation & Revocation

| Threat | Category | Vector / Risk | Existing Controls & Code Anchors | Gaps / Planned Controls |
|---|---|---|---|---|
| Agent impersonation | Spoofing | Stolen bearer assertion or forged JWK | `private_key_jwt` ES256 assertion verified against registered public JWK + RFC 7638 thumbprint (`crates/monaca-server/src/protocol.rs`, `packages/ui/src/lib/thumbprint.ts`) | SDK signing helper `R8-01` in Batch O |
| Scope/audience escalation via delegation | Elevation | Agent requesting broader scopes or longer TTL than parent grant | `monaca-agent::attenuate()` enforces scope subset, narrow `aud`, 300s `DELEGATED_TOKEN_TTL_SECS` (`crates/monaca-agent/src/lib.rs`) | Multi-hop RFC 8693 + proptest in `R6-01` (M3) |
| Delegated agent calling `/v1/*` admin API | Elevation | Agent presenting delegated token with `act` claim to management endpoints | `authorize_admin` explicitly rejects tokens carrying an `act` claim (`crates/monaca-server/src/management.rs`) | — |
| Revoked grant or disabled agent still minting tokens | Elevation | Cached grant or stale verification state | `token` endpoint queries DB grant/agent/key liveness per request; `/v1` checks `revoked_access_tokens` + `account_liveness` (`ADR-0004`) | Cross-process SSE revocation push `R6-04` (M3) for `@monaca/mcp` |
| Unauthorized MCP tool execution | Elevation / Repudiation | Missing or insufficient scope on tool call | `@monaca/mcp` `resourceGuard` fails closed (`503` before JWKS sync), enforces tool scope (`403 insufficient_scope`), writes `/internal/audit` synchronously before returning tool output (`packages/mcp/src/guard.ts`) | Tool-level Cedar policy evaluation `R6-05` (M3) |

### 3.3 Multi-Tenancy (`NOINHERIT`, Per-Tenant DB, Per-Org Role)

| Threat | Category | Vector / Risk | Existing Controls & Code Anchors | Gaps / Planned Controls |
|---|---|---|---|---|
| Cross-tenant data leak | Info Disclosure | Query routing error or shared table bug | Physical database per tenant (`mt_<short>`); tenant pool validated via `validate_database_name` (`crates/monaca-store/src/lib.rs`) | — |
| Cross-organization data leak within a tenant | Info Disclosure / Tampering | Missing `WHERE org_id = ...` or wrong `search_path` | Per-org schema (`org_<oshort>`) + per-org role (`t<tshort>_o<oshort>`); `monaca_app` is `WITH INHERIT FALSE`; `with_org_tx` runs `SET LOCAL search_path` + `SET LOCAL ROLE` (`ADR-0002`, `crates/monaca-store/src/lib.rs`); org roles have no privileges on tenant account, identifier, credential, session or migration-ledger tables | — |
| SQL identifier injection | Tampering | User-supplied tenant/org slug in `CREATE SCHEMA` / `SET LOCAL ROLE` | Strict slug grammar + `quote_ident()` on all dynamic identifiers (`crates/monaca-store/src/lib.rs`) | — |
| Custom domain enumeration / lifecycle leak | Info Disclosure | Probing custom hosts for suspended/archived/unknown tenants | `custom_host_gate` re-reads `tenant_by_slug` and returns uniform `404 MONACA_NOT_FOUND` for unknown, unverified, degraded, revoked, or suspended/archived bindings and non-allowlisted paths (`/readyz`, `/healthz`, `/v1/*`, `/internal/*`) (`crates/monaca-server/src/domains.rs`) | — |

### 3.4 BFF / Gateway / Internal Surface

| Threat | Category | Vector / Risk | Existing Controls & Code Anchors | Gaps / Planned Controls |
|---|---|---|---|---|
| Token theft via XSS in Console SPA | Info Disclosure | Browser JS reading OAuth access/refresh tokens | BFF keeps tokens server-side (`apps/gateway/src/sessions.ts`); browser only receives HttpOnly `SameSite=Lax` session cookie (`apps/gateway/src/bff.ts`) | — |
| External access to `/internal/*` | Elevation | Client sending forged `/internal/audit` or reading dev `/internal/mail` | Gateway never proxies `/internal/*`; server requires `MONACA_INTERNAL_SECRET` via `InternalAuth` constant-time check before body parsing (`internal.rs`); `/internal/mail` unmounted (`404`) when `MONACA_ENV=prod` (`routes.rs`) | `/internal/*` mTLS planned (`R11-05`, M5) |
| Readiness probe credential leak or DoS | Info Disclosure / DoS | `/readyz` returning raw `sqlx`/DSN error or hanging on pool `acquire_timeout` | `/readyz` bounds `SELECT 1` with a 2s timeout and returns static `{"status":"unavailable","db":"error"}` on failure (`routes.rs`); gateway forwards `GET`/`HEAD /readyz` and rejects `POST` with `405` (`apps/gateway/src/index.ts`) | — |
| Forged `X-Forwarded-For` rate-limit bypass | DoS / Spoofing | Client spoofing IP header to evade IP limiter | Server ignores `X-Forwarded-For` unless immediate peer matches `MONACA_TRUSTED_PROXY_CIDRS` and reads rightmost untrusted hop (`crates/monaca-server/src/ip_limit.rs`, `apps/gateway/src/index.ts`) | — |

### 3.5 Crypto / KEK / JWKS Rotation

| Threat | Category | Vector / Risk | Existing Controls & Code Anchors | Gaps / Planned Controls |
|---|---|---|---|---|
| Weak dev secrets shipped to production | Info Disclosure / Spoofing | Starting prod with `MONACA_DEV_KEK` or default secrets | `Config::validate` and `deploy/remote-deploy.sh` fail fast when `MONACA_ENV=prod` has dev defaults, missing secrets, or non-64-hex `MONACA_KEK` | — |
| KEK compromise or lock-in on rotation | Info Disclosure / Availability | Inability to rotate master KEK without invalidating sealed rows | `MONACA_KEK_PREVIOUS` dual-read fallback + atomic `monaca-server rewrap` CLI (`crates/monaca-server/src/rewrap.rs`, `docs/contracts/m0.md §10.7`) | KMS/Vault `KeyProvider` planned (`R11-04`, M5) |
| Signing key compromise or unrotatable `kid` | Spoofing / Availability | Single ES256 signing key per tenant without overlap rotation | `tenant.signing_keys` sealed at rest with tenant DEK | Smooth ES256 `kid` auto-rotation + retiring overlap period `R1-06` (M2 Batch O) |
| In-process napi crash / I/O leakage | DoS / Elevation | Native module performing network/DB calls or sharing pools | `monaca-core` / `monaca-napi` forbid `unsafe_code` and perform zero I/O; caches pushed explicitly from TypeScript (`ADR-0001`) | — |

### 3.6 Audit Hash Chain

| Threat | Category | Vector / Risk | Existing Controls & Code Anchors | Gaps / Planned Controls |
|---|---|---|---|---|
| Silent audit log tampering or deletion | Tampering / Repudiation | Modifying historical audit rows or breaking chain continuity | `SHA256(prev_hash \|\| jcs(event))` with `FOR UPDATE` on `audit_chain_head` (`crates/monaca-audit/src/lib.rs`, `repo.rs`); verification via `GET /v1/orgs/{org}/audit/verify` and `monaca-server audit verify` | — |
| Polling-induced log inflation / self-DoS | DoS / Repudiation | Reading `/v1/audit` or `/v1/orgs/{org}/audit` appending read events | Audit reads are strictly read-only (`SELECT` only, `docs/contracts/m0.md §8.5`); `limit` clamped to `1..=200` and filter values bounded to 200 chars | SIEM export `/v1/audit/export` planned (`R10-01`, M5) |

---

## 4. Known Residual Risks & Mitigation Schedule

1. **KMS / Vault KEK (`R11-04`, M5):** Currently `EnvKeyProvider` reads `MONACA_KEK` from environment variables; production deployments rely on host/secret-manager protection until KMS/Vault transit wrapping lands.
2. **JWKS `kid` Auto-Rotation (`R1-06`, M2 Batch O):** KEK rotation exists (`rewrap`), whereas tenant ES256 token signing key rotation with overlap verification is scheduled for Batch O.
3. **Internal Service mTLS (`R11-05`, M5):** `/internal/*` currently authenticates callers with a shared `MONACA_INTERNAL_SECRET` over private/loopback networking; mTLS client certificate + SAN/CN enforcement is scheduled for M5.
4. **Cross-Instance Revocation Push (`R6-04`, M3):** Access token revocations are immediately enforced on `/v1/*` and `/oauth2/userinfo`, while `@monaca/mcp` in-process verification relies on short TTL (300s) until the `/internal/revocations/stream` SSE push lands in M3.
5. **Cedar Policy Engine (`R5-01`, `R5-02`, M3):** `monaca-policy` currently enforces scope-based authorization; full Cedar RBAC/ABAC policy evaluation is scheduled for M3.
6. **Observability & PITR Drills (`R11-02`, `R11-03`, M5):** Structured JSON logs and `/metrics` are active; OTLP export and automated WAL/PITR drills are scheduled for M5.
