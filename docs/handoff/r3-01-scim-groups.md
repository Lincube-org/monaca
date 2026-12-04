# Handoff: SCIM Groups (R3-01) — closed

- **Status:** Complete and verified over real HTTP. `docs/requirements.md` counts R3-01 as done;
  the table stands at 39/77 with no partial row.
- **Decision:** ADR-0007 option 1 — a SCIM API key is bound to **one organisation**. Shipped in
  `tenant_71.sql`; a Groups request with an unbound key is `400`.
- **Fixed while verifying:** `GET /Groups` used to render `members` as an empty array regardless of
  stored membership. It now reads `group_members` for each group. Group creation validates every
  member first and writes the group plus memberships in one transaction, so a stale member id cannot
  leave a half-created group.
- **Evidence:** `r3_01_scim_groups_round_trip_members_and_unbound_key_refusal` (DB-backed) plus 36
  SCIM tests pass; `scim-groups-final-e2e.sh` covers 17 HTTP assertions (401/400/409/204/404 and the
  member round trip). The sections below are retained as the original implementation plan.

## What exists

| Piece | Where | State |
|---|---|---|
| Decision | `docs/adr/0007-scim-surface-and-token.md` ("Open gap found", option 1) | Accepted |
| Mapping | `scim::parse_group_create`, `scim::group_resource` | written, 7 tests |
| Store | `Store::{create_group, groups, delete_group, add_group_member, remove_group_member, group_members}` | already used by `/v1/orgs/{org}/groups` |
| Schemas | `body = serde_json::Value` in `responses(...)` | proven to satisfy the R8-09 floor |
| Bulkhead | `scim_admin(state, headers, slug)` | shared auth helper, already used by Users |

## Three steps, in order

### 1. Give the API key an organisation

- Add `org_id uuid NULL` to `tenant.api_keys` (a tenant migration, e.g. `tenant_72.sql`).
- `CreateApiKeyBody` gains `org: Option<String>` (the `org_…` id or slug).
- `principal_from_key` returns it, or a small `ScimScope { tenant, org }` alongside.
- **Do not make it optional for SCIM Groups**: a Groups call with an unbound key must be `400`, not
  "first org" — picking silently is the failure ADR-0007 argues against.

### 2. Three handlers

| method | path | store calls |
|---|---|---|
| GET | `/t/{tenant}/scim/v2/Groups` | `groups()` → `group_resource` each |
| POST | `/t/{tenant}/scim/v2/Groups` | `parse_group_create` → `create_group` → add each `member_ids` via `add_group_member` |
| DELETE | `/t/{tenant}/scim/v2/Groups/{id}` | `delete_group` |

Every `responses(...)` needs `body = serde_json::Value` or the R8-09 floor fails — the trap that cost
three rounds on Users.

### 3. Routes, in **four** places

`SURFACE` entry, `paths(...)` in the `#[openapi(...)]` derive, the `.route(...)` chain, and the
`#[utoipa::path]` on the handler. Miss any one and the drift/coverage tests fail. Verify with
`grep -c 'crate::scim::' crates/monaca-server/src/routes.rs` before committing.

## Acceptance

1. `POST /Groups {"displayName":"eng","members":[{"value":"<acc id>"}]}` → `201`
2. `GET /Groups` → the group with one member
3. `GET /Groups` for a tenant with no groups → `Resources: []`, `totalResults: 0`
4. `DELETE /Groups/{id}` → `204`; `GET` → empty
5. `POST /Groups {"displayname":"eng"}` (misspelled) → `400 invalidPath`
6. A key with **no** org → `POST /Groups` → `400`

Step 6 is the one that proves the decision is implemented rather than merely documented.

## Not in scope

Role bindings. ADR-0007 §5 keeps them out of the SCIM surface so a leaked SCIM credential can move
people between groups but cannot change what a group grants.
