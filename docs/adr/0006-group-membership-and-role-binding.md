# ADR-0006: Group Membership Scope and Which Role Table Groups Bind

- **Status:** Accepted (decided during implementation; reversible while no migration has shipped)
- **Date:** 2026-12-03
- **Deciders:** Monaca Architecture (`docs/requirements.md R3-03`, `docs/contracts/m0.md §5.7`)
- **Blocks:** R3-03 (user groups), and therefore SCIM Groups (R3-01)

## Context

R3-03 needs a `groups` table whose members hold roles. Implementing it surfaced a question that the
schema cannot answer on its own: **there are two `roles` tables**, and a foreign key must pick one.

| | `tenant.roles` | per-org `roles` (`org_2.sql`) |
|---|---|---|
| schema | `tenant` (one per tenant database) | one per `org_<oshort>` |
| columns | `name, description, permissions, created_at, updated_at` | `name, description, scopes, created_at` |
| written by | `Store::create_role` / `update_role` | `provision_org` + org migrations |
| bound to accounts by | not bound to accounts directly | `member_roles(account_id, role_id)` |
| consumed by | the `/v1/roles` management API | token issuance (scopes on access tokens) |

My first attempt created `org_3.sql` with `group_roles.group_id → groups(id)` and
`group_roles.role_id → roles(id)` **inside the org schema**, i.e. the second table. That was withdrawn
before merging, because the foreign key would have looked correct while granting nothing if the
runtime actually reads the first.

## The finding that resolves it

The two tables are **not two versions of the same concept** — they govern different surfaces:

- `tenant.roles.permissions` are validated against the *management* scope grammar (`management:read`,
  `management:write`, `management:full`) and answer "may this account call the management API, and how
  much of it".
- per-org `roles.scopes` are resource scopes (`tools:read`, `tools:write`) and answer "what may a token
  minted in this organisation carry".
- `member_roles` already binds the second kind to an account **within one organisation**, which is
  exactly the granularity a group needs.

So the choice is not arbitrary: a group is a way to grant *resource* scopes to a set of people in one
organisation, which is the org-role axis.

## Decision

1. **Groups are organisation-scoped.** A group lives in the org schema alongside `members`, because
   membership is an organisation-level fact: the same person may be in different groups in different
   organisations, and leaving an organisation must take the group memberships with it.
2. **Groups bind per-org `roles`, not `tenant.roles`.** Effective org roles for an account become
   `member_roles ∪ { roles of every group the account belongs to }`. `tenant.roles` continues to
   govern management-API permissions and is out of scope for groups.
3. **Bindings are references, not copies.** `group_roles` stores `(group_id, role_id)`; the role's
   scopes are never copied into `member_roles`. Removing someone from a group is then one `DELETE`,
   not a sweep that can half-succeed, and editing a role's scopes immediately affects every member.
4. **Role resolution happens at token issuance, and only there.** The access token carries the union
   of scopes; no verifier needs to know about groups. This keeps the verification path exactly as
   fast as it is today and keeps the group graph out of `monaca-core`.
5. **Deleting a group or a role cascades the bindings** (`ON DELETE CASCADE`) so no group can point at
   a role that no longer exists.

## Consequences

- **Positive:** One role model per surface, no duplicated scope storage, and removing a person from a
  group revokes their group-derived scopes at the next token issuance without a sweep. SCIM Groups can
  be expressed as CRUD over these three tables plus a membership filter.
- **Negative / Trade-offs:**
  - Existing tokens keep their scopes until they expire. That is the same exposure every scope change
    already has; the mitigation is the short access-token TTL, not a special case for groups.
  - A group whose role is edited changes the effective permissions of everyone in it at once, which is
    powerful and therefore needs the audit trail: `group.role.bound` / `group.role.unbound` must be
    recorded, not just the role edit.
  - `tenant.roles` remains a second concept with a similar name; the naming collision is a
    documentation hazard that this ADR records but does not remove. Renaming it is a separate,
    migration-heavy change.
- **Open question for the decider:** whether a group may be bound to a role in a *different*
  organisation. The recommendation is **no** — a group is org-scoped and so is its role — which the
  schema should enforce with a composite foreign key rather than by convention.
