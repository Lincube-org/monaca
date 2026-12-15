# ADR-0002: Multi-Tenancy Isolation (`DB per Tenant`, `Schema + Role per Org`, `NOINHERIT`)

- **Status:** Accepted
- **Date:** 2026-11-27
- **Deciders:** Monaca Architecture (`docs/architecture.md §3`, `docs/contracts/m0.md §5`)

## Context
Monaca serves multiple SaaS tenants, each containing multiple organizations. Tenants require strong physical isolation, independent signing keys, and independent lifecycles (`provisioning`, `active`, `suspended`, `archived`), while users (accounts and credentials) exist once at the tenant level and can belong to multiple organizations within that tenant. Sharing a single flat schema with `WHERE tenant_id = ? AND org_id = ?` leaves every query one forgotten predicate away from cross-tenant or cross-org data leakage.

## Decision
1. **One database per tenant (`mt_<short>`) + one control catalog (`monaca_control`):**
   - `monaca_control` stores cluster registrations, tenant catalog rows, custom domain routes, and platform admin metadata.
   - Each tenant owns its own PostgreSQL database (`mt_<short>`) containing the fixed `tenant` schema (accounts, credentials, sessions, clients, signing keys, organizations, tenant audit chain). All SQL against `tenant` uses explicit `tenant.*` qualification.
   - Because `CREATE DATABASE` cannot run inside a PostgreSQL transaction, tenant provisioning uses an idempotent, resumable saga (`tenants.state`: `provisioning → active`).
2. **One schema and one PostgreSQL role per organization (`org_<oshort>`, `t<tshort>_o<oshort>`):**
   - Each organization receives its own schema `org_<oshort>` (members, agents, agent keys, grants, policies, org audit chain) and a dedicated PostgreSQL role `t<tshort>_o<oshort>` inside a single atomic DDL transaction.
   - Queries inside `Store::with_org_tx` / `Store::begin_org` execute `SET LOCAL search_path = <org_schema>` and `SET LOCAL ROLE <org_role>`, keeping org SQL unqualified.
   - An org role cannot read tenant-wide account, identifier, credential, session, organization, revocation or migration-ledger tables. Organization member IDs are read under the org role, then email addresses are resolved through the tenant pool. Security-definer functions validate writes to the shared agent directory and revocation log against the organization selected by `SET LOCAL ROLE`.
3. **`monaca_app` uses `WITH INHERIT FALSE` (`NOINHERIT`):**
   - The request-path database login `monaca_app` is granted membership in each `t<tshort>_o<oshort>` role, **but** is created with `NOINHERIT`. Without `NOINHERIT`, PostgreSQL grants the union of all org privileges immediately on connect.
   - Startup verification (`StoreConfig` + role check) ensures `monaca_app` cannot bypass `SET LOCAL ROLE`, and all new org/tenant migrations explicitly grant required privileges to `monaca_app` / org roles (`docs/contracts/m0.md §5.5`).
4. **Identifier validation & runtime `sqlx` queries:**
   - Dynamic database/schema/role names are validated against strict identifier rules and wrapped with `quote_ident`, never constructed from raw user input.
   - Queries use runtime `sqlx::query` / `query_as` (`FromRow`) rather than compile-time `sqlx::query!` macros so Windows/CI workflows do not depend on offline `.sqlx` caches.

## Consequences
- **Positive:** Physical tenant isolation, defense-in-depth database RBAC per org (a wrong `search_path` is still blocked by PG role permissions), and PgBouncer transaction-pooling compatibility via `SET LOCAL`.
- **Negative / Trade-offs:** Every new tenant or org migration must remember to grant `SELECT/INSERT/UPDATE/DELETE` (and sequence usage if any) to `monaca_app` / org roles; per-tenant connection pools require bounded LRU caching (`StoreConfig::tenant_pool_cache`).

## Code & Contract Anchors
- `docs/architecture.md` §3
- `docs/contracts/m0.md` §5.1–§5.5
- `crates/monaca-store/src/{lib.rs,provision.rs,migrate.rs,repo.rs}`
- `crates/monaca-store/migrations/{control,tenant,org}.sql`
