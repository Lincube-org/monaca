# ADR-0007: SCIM 2.0 Surface, Authentication and Account Mapping

- **Status:** Accepted (option 1 chosen; reversible while no SCIM Groups route has shipped)
- **Date:** 2026-12-04
- **Deciders:** Monaca Architecture (`docs/requirements.md R3-01`)
- **Depends on:** ADR-0006 (groups), ADR-0004 (zero-delay revocation)

## Context

R3-01 asks for SCIM 2.0 Users and Groups so an HR system or identity provider can push create, update
and deactivate into Monaca, with deactivation invalidating sessions. The requirement names the negative
case too: a SCIM call from one tenant must not reach another.

There is **no SCIM code in the repository** — this is greenfield. Three decisions have to be made
before the first handler, because getting them wrong is expensive to undo.

## Decision

### 1. Authentication: reuse API keys, not a new credential type

A SCIM client authenticates with `Authorization: Bearer mon_…` — the existing API-key credential
(`crates/monaca-server/src/api_keys.rs`). A new key scope, **`scim:users`**, gates the surface.

Rationale: API keys are already rotatable, revocable, audited and bound to exactly one tenant, which
is precisely the "one tenant cannot reach another" property the requirement asks for. A second bearer
credential type would duplicate all of that and drift.

**Tenant isolation is therefore structural, not a check**: the key row carries the tenant, so a key
from tenant A cannot address tenant B — there is no path parameter naming a tenant to forge.

### 2. Paths: tenant-scoped, no tenant segment

`/t/{tenant}/scim/v2/{Users,Groups,ServiceProviderConfig,ResourceTypes,Schemas}`.

The `{tenant}` segment resolves the tenant for routing (custom host or slug), and the key must belong
to that tenant. Two independent facts must agree; a mismatch is `401`, never `404`, because a SCIM
client with a wrong-tenant key has a configuration error, not a missing resource.

### 3. Mapping: SCIM `User` ↔ Monaca `Account`, `userName` = email

- `userName` maps to the account's email; it is the external id and must be unique per tenant.
- `externalId` is stored verbatim and is what an IdP uses to correlate; it is **not** the primary key.
- `active: false` (PATCH or DELETE) is **deactivation, not deletion**: it must revoke sessions and
  grants immediately (ADR-0004's zero-cache path), because the requirement's acceptance is "推送停用
  → 会话同步失效". A SCIM `DELETE` that merely hid the row would leave live sessions.
- Attributes Monaca does not model (`name.givenName`, `phoneNumbers`, `title`) are accepted and
  ignored rather than rejected: an IdP sends its whole schema, and a 400 on a field we do not model
  breaks a sync that is otherwise correct. Unknown *top-level* attributes are still rejected so typos
  in `userName` are not silently dropped.

### 4. Filtering: a deliberate subset

Support exactly `filter=userName eq "…"` and `filter=externalId eq "…"` — the two an IdP actually uses
to look up a user before creating it. Anything else is `400 invalidFilter`, per RFC 7644 §3.4.2.2's
provision for partial support. Claiming full filter support and silently ignoring an operator would
turn "update the right user" into "update the first user", which is worse than refusing.

### 5. Groups come free once ADR-0006 lands

SCIM `Group` maps to `groups`, `members` to `group_members`, and SCIM's `displayName` to `groups.name`.
Role bindings are **not** exposed through SCIM: an IdP manages who is in a group, not what the group
grants. Keeping that split means a compromised SCIM credential cannot escalate permissions, only move
people between groups whose grants an administrator already set.

## Open gap found before implementing SCIM Groups (round 87)

ADR-0006 fixed groups as **organisation-scoped**, but the paths above carry only `{tenant}`. A SCIM
`Group` therefore has no organisation to live in, and the mapping in §5 is incomplete: it says
`groups`/`group_members` without saying *which* org's tables.

Three ways out, in order of preference:

1. **Bind the SCIM connection to one organisation.** A key gains an optional org scope, chosen when
   the key is created; `/t/{tenant}/scim/v2/Groups` then resolves to that org. Cost: a tenant wanting
   two orgs synced needs two keys. This matches how an IdP connector is configured — one connection,
   one target — and keeps the path shape in §2 unchanged.
2. **Put the org in the path**: `/t/{tenant}/o/{org}/scim/v2/Groups`. Explicit, but it makes Users
   and Groups have different path depths, and an IdP that hard-codes one base URL cannot be pointed at
   both.
3. **Pick the caller's single organisation** when an account belongs to exactly one. Simplest, but it
   silently breaks for anyone in two, and "silently breaks" is the failure mode this project keeps
   paying for.

Recommendation: **option 1**. It is the only one where the configuration an administrator writes
matches the isolation the service enforces.

Until this is decided, SCIM `Users` is complete and verified (create, read, update, deactivate,
including session revocation on deactivate); SCIM `Groups` is deliberately not started.
## Consequences

- **Positive:** No new credential type; tenant isolation is structural; deactivation has real effect
  because it reuses the existing revocation path; the SCIM surface is small enough to test properly.
- **Negative / Trade-offs:**
  - SCRAM/reflected token, RFC 7643 §3.1 — a SCIM client will see only the attributes Monaca models,
    so an IdP that requires round-tripping of unmodelled attributes will not be fully satisfied.
  - One API key per tenant per SCIM connection; rotating it breaks the IdP until it is updated. That is
    the normal operating cost of bearer credentials and is why key rotation is audited.
  - `filter` is deliberately partial. A future IdP needing `and`/`sw` will require extending it, and
    that extension must not silently accept operators it does not implement.
- **Open question for the decider:** whether a SCIM-created account should be marked so a later
  interactive login knows the identity is externally owned (and should not offer password reset). The
  recommendation is **yes** — a `source = 'scim'` column — because otherwise an HR push and a
  self-service password reset can fight over the same account.
