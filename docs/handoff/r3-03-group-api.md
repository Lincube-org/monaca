# Handoff: finishing the group API (R3-03)

- **Status:** R3-03 is partially implemented. Schema, store and scope-granting are done and merged;
  the HTTP surface is written but **not routed**.
- **Why this file exists:** the work left is small but has three traps that already cost two failed
  CI cycles. They are written down here so the next attempt does not rediscover them.

## What is already in `main`

| Piece | Location | State |
|---|---|---|
| Schema | `crates/monaca-store/migrations/org_3.sql` (+ registered as ORG version 3) | merged, CI green |
| Store | `Store::{create_group, groups, delete_group, add_group_member, remove_group_member, group_members, bind_group_role, unbind_group_role, group_role_scopes}` in `repo.rs` | merged, CI green |
| Typed id | `GroupId` (`grp_…`) in `crates/monaca-types/src/id.rs` | merged |
| Handlers | `crates/monaca-server/src/groups.rs` (8 handlers) | merged **but unreachable** |
| Scope granting | `group_role_scopes` unioned into `org_role_scopes` in `protocol.rs` | merged — this is where groups actually grant |
| Design | `docs/adr/0006-group-membership-and-role-binding.md` | Accepted |

## What is left

Wire the five routes. That is all that stands between the current state and a working API.

### Trap 1 — the coverage floor rejects routes without response schemas

`routes::tests::the_documented_response_schema_coverage_never_regresses` (R8-09) fails the moment a
route exists without an OpenAPI response schema, because coverage drops below its floor. **Do not
lower the floor.** Annotate instead.

**Both halves are required, and I learned this the hard way: an annotation alone is not enough.**

1. `#[utoipa::path(...)]` on the handler with a `responses(...)` that names a `body = …` schema, and
   that schema type deriving `ToSchema` (done in `groups.rs`: `GroupView`, `GroupList`,
   `CreateGroupBody`).
2. **Register the operation in the OpenAPI document** — the measurement is taken over the *generated*
   document, so a handler that is annotated but never added to whichever `paths(...)` list builds
   `ApiDoc` contributes nothing and the floor still fails. Find where the existing handlers are listed
   (search for `routes::tests::the_documented_response_schema_coverage_never_regresses` and the
   `OpenApi` derive that feeds it) and add the eight group operations there.

With 8 new operations the surface grows from 208 to 216, and the floor is `with_schema*100 >=
total*22`, i.e. ≥ 48 schemas. The three schemas above take it to 50, which passes with margin.
Do the arithmetic yourself rather than trusting this note — the numbers move as other work lands.

### Trap 2 — the router needs `put`

`crates/monaca-server/src/routes.rs` imports `use axum::routing::{delete, get, patch, post};`.
`add_member` / `bind_role` are `PUT`, so the import must gain `put` in the same change. This cost one
red CI cycle on its own.

### Trap 3 — two places to edit, and `str.replace` silently misses

`SURFACE` (around line 440) and the `Router` chain (around line 1110) are separate lists, and the
workspace file is CRLF — a PowerShell `.Replace` against `\n` text silently does nothing. Use exact
text edits (`edit` tool), then **grep for `crate::groups::` and for the SURFACE description string**
before committing. A green CI does not prove the routes are reachable; only the grep does.

### The routes to add

| method | path | handler |
|---|---|---|
| GET | `/v1/orgs/{org}/groups` | `groups::list_groups` |
| POST | `/v1/orgs/{org}/groups` | `groups::create_group` |
| DELETE | `/v1/orgs/{org}/groups/{group}` | `groups::delete_group` |
| GET | `/v1/orgs/{org}/groups/{group}/members` | `groups::list_members` |
| PUT / DELETE | `/v1/orgs/{org}/groups/{group}/members/{account}` | `groups::add_member` / `remove_member` |
| PUT / DELETE | `/v1/orgs/{org}/groups/{group}/roles/{role}` | `groups::bind_role` / `unbind_role` |

## Acceptance — run this, not just CI

CI proves it compiles and that coverage did not regress. It does **not** prove a group grants
anything. The check that matters:

1. `POST /v1/orgs/acme/groups {"name":"eng"}` → 201, note the `grp_…` id
2. `PUT /v1/orgs/acme/groups/{grp}/members/{acc}` → 204
3. `PUT /v1/orgs/acme/groups/{grp}/roles/{rol}` where the role carries `tools:read` → 204
4. Mint a token for that account requesting `tools:read`. **Before** the group binding this must fail
   with `MONACA_INSUFFICIENT_SCOPE`; **after**, it must succeed and the token's `scope` must contain
   `tools:read`.
5. `DELETE` the member, mint again → refused again. This is the property that makes group membership
   worth having: revocation by removing from a group, not by editing a role.

Step 4's "before" half is the part that is easy to skip and the part that proves the group is the
reason the scope appeared.

## Acceptance blocker found (round 61)

The scope-granting acceptance cannot be run against the demo deployment as it stands: the org schema
(`org_8qq5mh2s` in tenant DB `mt_6dyjh7bq`) has an **empty `roles` table**, and no management API
creates org-scoped roles — `/v1/roles` writes `tenant.roles` (management permissions), a different axis
(ADR-0006). So there is no role carrying a resource scope like `tools:read` to bind.

To run it, do one of:

1. **Seed an org role by SQL** into `org_<x>.roles (id, name, description, scopes)`, bind it via the
   API, and mint a token through a flow that yields account-bound org scopes (authorization_code or
   token_exchange; client_credentials yields the client token, not the account's). Confirm the scope is
   refused before the binding and present after, then remove the member and confirm refusal again.
2. **Extract the scope check into a pure function** taking (direct_scopes, group_scopes, requested) and
   unit-test the union there. It does not prove the DB join, but it runs in CI and would catch a wiring
   regression.

Option 2 is the better permanent guard; option 1 is what proves the feature end to end.

## Not in scope for this task

- `group.*` audit events. They are required before this is production-grade (a group whose role is
  edited changes everyone's permissions at once), but they are a separate, additive change and should
  not block the routes.
- SCIM Groups. It is expressed as CRUD over these same tables plus a filter; it should be its own task
  and it depends on the routes existing.
