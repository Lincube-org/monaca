# ADR-0003: Deliberate Architectural Exclusions & ADR-First Reversal Gate

- **Status:** Accepted
- **Date:** 2026-11-27
- **Deciders:** Monaca Architecture & Product Hardening (`docs/requirements.md §2.3`, `docs/roadmap.md`)

## Context
During post-M0 hardening (batches A–M and SAML SP) and the 2026-11-27 baseline inventory (`docs/requirements.md`), several capabilities commonly found in legacy IAM products were deliberately excluded or constrained to prevent weak security paths, ambiguous identity models, or hidden operational fragility. Without an explicit record and governance rule, future contributors might misclassify these decisions as bugs or reintroduce weaker entry points without review.

## Decision
The following behaviors documented in `docs/requirements.md §2.3` are **intentional design choices**, not defects:
1. **No phone number as an account login identifier (`tenant_49.sql`):** Migration `tenant_49` removed the `phone` kind from `account_identifiers` (failing loudly if phone rows exist rather than silently deleting data). SMS was a verification channel only (`POST /t/{tenant}/verification/sms`), not a primary login identifier (`R2-02`).
   **Superseded by [ADR-0005](0005-phone-number-as-a-sign-in-identifier.md):** the target market was later fixed as domestic China first, where a mobile number is the primary consumer identifier, so `R2-02` became a P1 admission requirement and `tenant_64` re-added the kind under an explicit identity model.
2. **No IdP-initiated SAML SSO (`crates/monaca-server/src/saml.rs`):** Every Monaca sign-in session is bound to an `interaction` and a client `redirect_uri`. The SAML ACS refuses missing `RelayState` and missing `InResponseTo` before touching state so unsolicited POSTs cannot create a looser second completion path.
3. **Unsigned SAML AuthnRequests & no encrypted SAML assertions (`saml.rs`):** The SP does not hold an AuthnRequest signing key or assertion decryption key; connector creation rejects IdP metadata with `WantAuthnRequestsSigned=true` at configuration time (`400`) and XML pre-scan rejects `<EncryptedAssertion>`.
4. **Database-backed shared rate counters instead of Redis:** Tenant and client rate-limit counters (`tenant.rate_limits`) share PostgreSQL rather than adding a Redis dependency; per-IP limiting runs bounded in-process (`IpRateLimiter`).
5. **No self-demotion of `is_tenant_admin` via HTTP API:** Only the owner CLI (`monaca-server tenant demote-admin`) can remove `is_tenant_admin` (audited as `account.tenant_admin_demoted`), preventing accidental or API-driven admin lockout.
6. **Implicit invitation acceptance on sign-in (`crates/monaca-server/src/orgs.rs`):** There is no separate invitation accept endpoint; signing in with the invited primary email admits the account to the target organization.
7. **ADR-First Reversal Gate:** Any future change that overturns one of these deliberate exclusions (for example, introducing phone-based sign-in `R2-02` or LDAP/AD `R3-02`) **must** first be proposed and accepted as a new numbered ADR in `docs/adr/`, followed by updating `docs/contracts/` and adding migrations plus positive and negative E2E tests. This gate was used for the first time by ADR-0005, which overturned §1.

## Consequences
- **Positive:** Prevents accidental security regressions (e.g. unauthenticated IdP-initiated login paths or silent identifier reintroduction) and makes scope boundaries explicit for implementers and auditors.
- **Negative / Trade-offs:** Reversing any exclusion (such as `R2-02` for domestic mobile-first deployments) requires an explicit design review and ADR before code changes.

## Code & Contract Anchors
- `docs/requirements.md` §2.3, §3 (`R2-02`, `R3-02`)
- `docs/roadmap.md` (Batch C/D, Batch I, Batch J, SAML section)
- `crates/monaca-store/migrations/tenant_49.sql`
- `crates/monaca-server/src/{saml.rs,orgs.rs,management.rs}`
